/* SPDX-License-Identifier: LGPL-2.1-or-later */

/*
 * Tests the C API of uapi16 through uapi16.h, against the shared or the
 * static library it is linked with. tests/capi.sh builds and runs it.
 *
 * It makes its trees in a directory of its own below TMPDIR, or below /tmp
 * where that is not set.
 *
 * A test declares its descriptors before the objects it makes from them,
 * so that a descriptor is closed after every object that was given it is
 * freed, and does not read from or write to one while such an object is
 * there.
 */

#define _GNU_SOURCE
/* Inode numbers and sizes of 64 bits, also where long has 32. */
#define _FILE_OFFSET_BITS 64

#include <dirent.h>
#include <dlfcn.h>
#include <endian.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <malloc.h>
#include <pthread.h>
#include <pwd.h>
#include <sched.h>
#include <semaphore.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#include <uapi16.h>

#include "layout.h"

#define _cleanup_(f) __attribute__((cleanup(f)))
#define ELEMENTSOF(x) (sizeof(x) / sizeof((x)[0]))

/* What a manifest starts every record with, UAPI16_RECORD_SEPARATOR, and
 * the records a test writes itself: a root that declares the code point
 * order and one that declares none, a file object that has a name and
 * nothing else, a signature object that has a mechanism and nothing else,
 * and the trailer. The media types of uapi16.h are string literals. */
#define RS "\x1e"
#define ROOT RS "{\"mediaType\":\"" UAPI16_MANIFEST_MEDIA_TYPE "\",\"order\":\"codepoint\"}\n"
#define ROOT_WITHOUT_ORDER RS "{\"mediaType\":\"" UAPI16_MANIFEST_MEDIA_TYPE "\"}\n"
#define FILE_OBJECT(name) RS "{\"name\":\"" name "\"}\n"
#define SIGNATURE_OBJECT(mechanism)                                                                \
        RS "{\"mechanism\":\"" mechanism "\",\"mediaType\":\"" UAPI16_SIGNATURE_MEDIA_TYPE "\"}\n"
#define TRAILER RS "{\"mediaType\":\"" UAPI16_TRAILER_MEDIA_TYPE "\"}\n"

/* The longest name of a file in a directory. That of a file object is
 * UAPI16_NAME_MAX. */
#define COMPONENT_MAX 255

/* The largest record of a manifest, and the size of a value of an extended
 * attribute that is small enough for Btrfs and XFS. */
#define RECORD_MAX (4 * 1024 * 1024)
#define XATTR_VALUE_SIZE 8192

/* The most data a regular file is hashed with: 1 TiB. */
#define HASHED_MAX (UINT64_C(1) << 40)

/* A directory on a tmpfs, which takes that many extended attributes since
 * Linux 6.6, and a directory of a test in it. */
#define MEMORY_DIR "/dev/shm"
#define MEMORY_TEMPLATE MEMORY_DIR "/uapi16-capi-XXXXXX"

/* How many descriptors the process may have open in the test that leaves
 * it none: few enough to open them all. */
#define DESCRIPTORS_MAX 64

/* What a child exits with that could not do what it is for. */
#define EXIT_SKIPPED 77

/* How much a pipe has room for at least: a page. A test that fills a pipe
 * before anything reads from it puts in no more. */
#define PIPE_ROOM 4096

/* The default features, which a manifest that lists none records: to put
 * into a set. */
#define DEFAULT_FEATURES                                                                           \
        UAPI16_FEATURE_MODE, UAPI16_FEATURE_UID, UAPI16_FEATURE_GID, UAPI16_FEATURE_SIZE,          \
                UAPI16_FEATURE_SHA256, UAPI16_FEATURE_SYMLINK, UAPI16_FEATURE_DEVICE,              \
                UAPI16_FEATURE_HARDLINK

/* The first and the last feature of a tree of files, the first and the last
 * feature of partitions, and the first number that is no feature. */
#define FIRST_FEATURE_OF_TREES UAPI16_FEATURE_MODE
#define LAST_FEATURE_OF_TREES UAPI16_FEATURE_FAT_SERIAL
#define FIRST_FEATURE_OF_PARTITIONS UAPI16_FEATURE_GPT_LABEL
#define LAST_FEATURE_OF_PARTITIONS UAPI16_FEATURE_GPT_FLAG_GROW_FILE_SYSTEM
#define NO_FEATURE ((uapi16_feature_t) (LAST_FEATURE_OF_PARTITIONS + 1))

/* Counts of more features than memory holds: one whose size in bytes wraps
 * around to 0, one whose size wraps to less, and one whose size is above
 * PTRDIFF_MAX. A call that is given one of them reads nothing of the list. */
static const size_t too_many_features[] = {
        SIZE_MAX / sizeof(uapi16_feature_t) + 1,
        SIZE_MAX,
        PTRDIFF_MAX / sizeof(uapi16_feature_t) + 1,
};

/* More numbers than there are features: a test asks an object for each
 * of them. */
#define FEATURES_MAX 64

/* The Linux inode flags a manifest has, with the bits FS_IOC_GETFLAGS gives
 * them: FS_APPEND_FL, FS_IMMUTABLE_FL, FS_NOATIME_FL, FS_NOCOW_FL and
 * FS_NODUMP_FL of <linux/fs.h>. FS_SYNC_FL is one a manifest does not have. */
#define APPEND_FL UINT32_C(0x00000020)
#define IMMUTABLE_FL UINT32_C(0x00000010)
#define NOATIME_FL UINT32_C(0x00000080)
#define NOCOW_FL UINT32_C(0x00800000)
#define NODUMP_FL UINT32_C(0x00000040)
#define SYNC_FL UINT32_C(0x00000008)
#define INODE_FLAGS (APPEND_FL | IMMUTABLE_FL | NOATIME_FL | NOCOW_FL | NODUMP_FL)

/* FS_IOC_GETFSUUID of <linux/fs.h>, since Linux 6.9, with the struct
 * fsuuid2 it fills: the size of what the file system identifies itself
 * with, and as many bytes of it. */
struct fs_uuid {
        uint8_t len;
        uint8_t uuid[16];
};
#define GET_FS_UUID _IOR(0x15, 0, struct fs_uuid)

/* The DOS attributes a manifest has a field for, with the bits a directory
 * entry of FAT has for them: hidden, system and archive. Read-only is one
 * it has no such field for, and directory and the label of the volume say
 * what kind of entry it is. The bits that FAT leaves unused can be
 * attributes of a later library. */
#define DOS_HIDDEN UINT32_C(0x02)
#define DOS_SYSTEM UINT32_C(0x04)
#define DOS_ARCHIVE UINT32_C(0x20)
#define DOS_READ_ONLY UINT32_C(0x01)
#define DOS_DIRECTORY UINT32_C(0x10)
#define DOS_VOLUME UINT32_C(0x08)
#define DOS_UNUSED UINT32_C(0xc0)
#define DOS_ATTRIBUTES (DOS_HIDDEN | DOS_SYSTEM | DOS_ARCHIVE)

/* The SHA-256 hashes of no data, of "abc", of the 56 bytes of FIPS 180-2
 * that take two blocks, of a million times "a", and of the data of the
 * files of the tests. */
#define SHA256_OF_NOTHING "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
#define SHA256_OF_ABC "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
#define TWO_BLOCKS "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
#define SHA256_OF_TWO_BLOCKS "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
#define SHA256_OF_A_MILLION_A "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
#define SHA256_OF_HELLO "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
#define SHA256_OF_TWICE "dc8ffdbf2736dbdf39508017ac594e0d069f3eee9b0f29ece256aa7d831f9ef6"

#define check(condition)                                                                           \
        do {                                                                                       \
                if (!(condition)) {                                                                \
                        fprintf(stderr, "%s:%d: %s is false\n", __FILE__, __LINE__, #condition);   \
                        abort();                                                                   \
                }                                                                                  \
        } while (0)

#define check_eq(got, want)                                                                        \
        do {                                                                                       \
                long long got_ = (long long) (got), want_ = (long long) (want);                    \
                if (got_ != want_) {                                                               \
                        fprintf(stderr, "%s:%d: %s is %lld, and %s is %lld\n", __FILE__, __LINE__, \
                                #got, got_, #want, want_);                                         \
                        abort();                                                                   \
                }                                                                                  \
        } while (0)

#define check_str(got, want)                                                                       \
        do {                                                                                       \
                const char *got_ = (got), *want_ = (want);                                         \
                if (!got_ || strcmp(got_, want_) != 0) {                                           \
                        fprintf(stderr, "%s:%d: %s is %s%s%s, and not \"%s\"\n", __FILE__,         \
                                __LINE__, #got, got_ ? "\"" : "", got_ ? got_ : "NULL",            \
                                got_ ? "\"" : "", want_);                                          \
                        abort();                                                                   \
                }                                                                                  \
        } while (0)

/* What the getter `getter` stores for `object` in a `type`: `none` where the
 * object does not have the field, as the getter then stores nothing. Any
 * other failure fails the test. */
#define GOT(type, getter, object, none)                                                            \
        ({                                                                                         \
                type got_ = (none);                                                                \
                int got_r_ = getter((object), &got_);                                              \
                if (got_r_ < 0 && (got_r_ != -ENODATA || got_ != (none))) {                        \
                        fprintf(stderr, "%s:%d: %s(%s) is %d\n", __FILE__, __LINE__, #getter,      \
                                #object, got_r_);                                                  \
                        abort();                                                                   \
                }                                                                                  \
                got_;                                                                              \
        })

/* The bytes the getter `getter` stores for `object`, with their size in
 * `ret_size` unless that is NULL: NULL and 0 where the object does not have
 * them, as the getter then stores nothing. Any other failure fails the
 * test. */
#define GOT_BYTES(getter, object, ret_size)                                                        \
        ({                                                                                         \
                const void *got_ = NULL;                                                           \
                size_t got_size_ = 0, *got_ret_size_ = (ret_size);                                 \
                int got_r_ = getter((object), &got_, &got_size_);                                  \
                if (got_r_ < 0 && (got_r_ != -ENODATA || got_ || got_size_ != 0)) {                \
                        fprintf(stderr, "%s:%d: %s(%s) is %d\n", __FILE__, __LINE__, #getter,      \
                                #object, got_r_);                                                  \
                        abort();                                                                   \
                }                                                                                  \
                if (got_ret_size_)                                                                 \
                        *got_ret_size_ = got_size_;                                                \
                got_;                                                                              \
        })

/* The getters most tests read as values. */
#define name_of(o) GOT(const char *, uapi16_file_object_name, o, NULL)
#define type_of(o) GOT(uint32_t, uapi16_file_object_type, o, 0)
#define user_name_of(o) GOT(const char *, uapi16_file_object_user_name, o, NULL)
#define group_name_of(o) GOT(const char *, uapi16_file_object_group_name, o, NULL)
#define read_only_of(o) GOT(uapi16_read_only_t, uapi16_file_object_read_only, o, UAPI16_READ_ONLY_UNSTATED)
#define symlink_target_of(o, ret_size) GOT_BYTES(uapi16_file_object_symlink_target, o, ret_size)
#define fs_label_of(o) GOT(const char *, uapi16_file_object_fs_label, o, NULL)
#define file_of(c) GOT(const char *, uapi16_contents_object_file, c, NULL)
#define url_of(c) GOT(const char *, uapi16_contents_object_url, c, NULL)
#define encoding_of(c) GOT(const char *, uapi16_contents_object_encoding, c, NULL)
#define contents_literal_of(c, ret_size) GOT_BYTES(uapi16_contents_object_literal, c, ret_size)
#define mechanism_of(s) GOT(const char *, uapi16_signature_object_mechanism, s, NULL)
#define key_of(s, ret_size) GOT_BYTES(uapi16_signature_object_key, s, ret_size)
#define signature_data_of(s, ret_size) GOT_BYTES(uapi16_signature_object_data, s, ret_size)
#define root_of(r) GOT(const uapi16_file_object *, uapi16_reader_root, r, NULL)
#define order_of(o) GOT(uapi16_order_t, uapi16_file_object_order, o, UAPI16_ORDER_NONE)
/* The getter of complete never fails with ENODATA, so 77, which is no
 * value of uapi16_complete_t, stands in for none. */
#define complete_of(o) GOT(uapi16_complete_t, uapi16_file_object_complete, o, 77)
#define files_of(r) GOT(uint64_t, uapi16_manifest_report_files, r, 0)
#define directories_of(r) GOT(uint64_t, uapi16_manifest_report_directories, r, 0)
#define others_of(r) GOT(uint64_t, uapi16_manifest_report_others, r, 0)
#define bytes_of(r) GOT(uint64_t, uapi16_manifest_report_bytes, r, 0)
#define entries_omitted_of(r) GOT(uint64_t, uapi16_manifest_report_entries_omitted, r, 0)
#define fields_omitted_of(r) GOT(uint64_t, uapi16_manifest_report_fields_omitted, r, 0)

/* Every kind of source. */
#define SOURCE_KINDS (UAPI16_ACCEPT_FILE | UAPI16_ACCEPT_URL | UAPI16_ACCEPT_LITERAL)

/* The first source of `o` whose kind is in `accept`, in `*ret`. Returns
 * whether there is one. Any failure fails the test. */
static bool first_source(const uapi16_file_object *o, uapi16_accept_flags_t accept, uapi16_source_t *ret) {
        size_t cursor = 0;
        int r = uapi16_file_object_next_source(o, accept, &cursor, ret, sizeof(*ret));

        check(r == 0 || r == 1);
        return r == 1;
}

/* What source_kind_of() says of an object without a source: no kind. */
#define NO_SOURCE UINT64_MAX

/* The kind of the first source of `o`, or NO_SOURCE where it has none. */
static uapi16_source_kind_t source_kind_of(const uapi16_file_object *o) {
        uapi16_source_t s;

        return first_source(o, SOURCE_KINDS, &s) ? s.kind : NO_SOURCE;
}

/* The bytes of the first literal of `o` as they are stored, and their size
 * in `ret_size` unless that is NULL: NULL and 0 where it has none. */
static const void *literal_of(const uapi16_file_object *o, size_t *ret_size) {
        uapi16_source_t s;
        bool found = first_source(o, UAPI16_ACCEPT_LITERAL, &s);

        if (ret_size)
                *ret_size = found ? s.literal_size : 0;
        return found ? s.literal : NULL;
}

static void closep(int *fd) {
        if (*fd >= 0)
                close(*fd);
}

static void freep(void *p) {
        free(*(void **) p);
}

/* The directory the trees of the tests are in, and its path. */
static int tmp_fd = -1;
static char tmp_path[PATH_MAX];

/* What takes a manifest that no test looks at: /dev/null. It is open for
 * as long as the tests run, and so for longer than any writer that is given
 * it. */
static int null_fd = -1;

static int make_dir(int dir_fd, const char *name) {
        int fd;

        check_eq(mkdirat(dir_fd, name, 0755), 0);
        fd = openat(dir_fd, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        check(fd >= 0);
        return fd;
}

static void make_file(int dir_fd, const char *name, const char *data) {
        _cleanup_(closep) int fd = openat(dir_fd, name, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);

        check(fd >= 0);
        check_eq(write(fd, data, strlen(data)), (ssize_t) strlen(data));
}

/* Removes the directory `name` in `dir_fd` with everything below it. */
static void remove_tree(int dir_fd, const char *name) {
        int fd = openat(dir_fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        struct dirent *entry;
        DIR *dir;

        check(fd >= 0);
        dir = fdopendir(fd);
        check(dir);
        while ((entry = readdir(dir))) {
                if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0)
                        continue;
                if (unlinkat(fd, entry->d_name, 0) < 0) {
                        check(errno == EISDIR || errno == EPERM);
                        remove_tree(fd, entry->d_name);
                }
        }
        closedir(dir);
        check_eq(unlinkat(dir_fd, name, AT_REMOVEDIR), 0);
}

/* How many descriptors the process has open. */
static size_t open_descriptors(void) {
        DIR *dir = opendir("/proc/self/fd");
        size_t count = 0;

        check(dir);
        while (readdir(dir))
                count++;
        closedir(dir);
        return count;
}

/* How many entries the directory `name` in `dir_fd` has. */
static size_t count_entries(int dir_fd, const char *name) {
        int fd = openat(dir_fd, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        struct dirent *entry;
        size_t count = 0;
        DIR *dir;

        check(fd >= 0);
        dir = fdopendir(fd);
        check(dir);
        while ((entry = readdir(dir)))
                if (strcmp(entry->d_name, ".") != 0 && strcmp(entry->d_name, "..") != 0)
                        count++;
        closedir(dir);
        return count;
}

/* How many bytes the file `fd` holds. */
static size_t size_of(int fd) {
        struct stat st;

        check_eq(fstat(fd, &st), 0);
        return (size_t) st.st_size;
}

/* Everything the file `fd` holds, and how much that is. */
static char *read_all(int fd, size_t *ret_size) {
        size_t size = size_of(fd), done = 0;
        char *data = malloc(size + 1);

        check(data);
        while (done < size) {
                ssize_t n = pread(fd, data + done, size - done, (off_t) done);

                check(n > 0);
                done += (size_t) n;
        }
        data[done] = 0;
        *ret_size = done;
        return data;
}

static char *read_file(int dir_fd, const char *name, size_t *ret_size) {
        _cleanup_(closep) int fd = openat(dir_fd, name, O_RDONLY | O_CLOEXEC);

        check(fd >= 0);
        return read_all(fd, ret_size);
}

/* A file without a name, to write a manifest to. */
static int scratch_file(void) {
        int fd = memfd_create("uapi16-capi", MFD_CLOEXEC);

        check(fd >= 0);
        return fd;
}

/* Makes the file `fd` empty, for the next manifest. */
static void empty(int fd) {
        check_eq(ftruncate(fd, 0), 0);
        check_eq(lseek(fd, 0, SEEK_SET), 0);
}

/* A file without a name that holds `text`, to read a manifest from. */
static int manifest_file(const char *text) {
        int fd = scratch_file();

        check_eq(write(fd, text, strlen(text)), (ssize_t) strlen(text));
        check_eq(lseek(fd, 0, SEEK_SET), 0);
        return fd;
}

/* The end to read from of a pipe that holds `text` and nothing after it. */
static int manifest_pipe(const char *text) {
        int fds[2];

        check(strlen(text) <= PIPE_ROOM);
        check_eq(pipe2(fds, O_CLOEXEC), 0);
        check_eq(write(fds[1], text, strlen(text)), (ssize_t) strlen(text));
        check_eq(close(fds[1]), 0);
        return fds[0];
}

/* A page that can be neither read nor written. A call that is given it with
 * a size of 0 does not look at it. */
static const void *unreadable(void) {
        static void *page;

        if (!page) {
                page = mmap(NULL, (size_t) sysconf(_SC_PAGESIZE), PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS,
                            -1, 0);
                check(page != MAP_FAILED);
        }
        return page;
}

/*
 * Writes the manifest of the tree `top_fd` to the descriptor `fd`: a writer
 * of uapi16_manifest_writer_open(), the walk of
 * uapi16_manifest_writer_add_tree() with `flags`, and
 * uapi16_manifest_writer_finish(), which stores the report in `ret_report`.
 * Returns what the first of them that fails returns, with its error in
 * `reterr_error`, or 0. The writer is freed before this returns.
 */
static int write_manifest(const uapi16_manifest_options *o, int fd, int top_fd, uapi16_add_flags_t flags,
                          uapi16_manifest_report **ret_report, uapi16_error **reterr_error) {
        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *w = NULL;
        int r;

        r = uapi16_manifest_writer_open(o, fd, &w, reterr_error);
        if (r < 0)
                return r;
        r = uapi16_manifest_writer_add_tree(w, top_fd, flags, reterr_error);
        if (r < 0)
                return r;
        return uapi16_manifest_writer_finish(w, ret_report, reterr_error);
}

/* The same with a writer of uapi16_manifest_writer_create_at(), for a new
 * file `name` in the directory `dir_fd`. */
static int create_manifest(const uapi16_manifest_options *o, int dir_fd, const char *name, int top_fd,
                           uapi16_add_flags_t flags, uapi16_manifest_report **ret_report,
                           uapi16_error **reterr_error) {
        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *w = NULL;
        int r;

        r = uapi16_manifest_writer_create_at(o, dir_fd, name, &w, reterr_error);
        if (r < 0)
                return r;
        r = uapi16_manifest_writer_add_tree(w, top_fd, flags, reterr_error);
        if (r < 0)
                return r;
        return uapi16_manifest_writer_finish(w, ret_report, reterr_error);
}

/* The manifest of the tree `top_fd` as write_manifest() writes it. */
static char *manifest_of(const uapi16_manifest_options *o, int top_fd, uapi16_add_flags_t flags,
                         size_t *ret_size) {
        _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *report = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        _cleanup_(closep) int fd = scratch_file();

        check_eq(write_manifest(o, fd, top_fd, flags, &report, &e), 0);
        check(report && !e);
        return read_all(fd, ret_size);
}

/* Checks that the `size` bytes at `data` are the `expected_size` at
 * `expected`. */
static void check_same(const void *data, size_t size, const void *expected, size_t expected_size) {
        check_eq(size, expected_size);
        if (size > 0)
                check_eq(memcmp(data, expected, expected_size), 0);
}

/* Checks that `data` is a whole manifest. */
static void check_manifest(const char *data, size_t size) {
        check(size > strlen(TRAILER));
        check_eq(data[0], UAPI16_RECORD_SEPARATOR);
        check(strstr(data, "\"mediaType\":\"application/vnd.uapi.16.manifest\""));
        check_eq(memcmp(data + size - strlen(TRAILER), TRAILER, strlen(TRAILER)), 0);
}

/* The hash that the hex digits `hex` spell. */
static void unhex(const char *hex, uapi16_sha256_digest_t *ret) {
        check_eq(strlen(hex), 2 * UAPI16_SHA256_SIZE);
        for (size_t i = 0; i < UAPI16_SHA256_SIZE; i++) {
                unsigned byte;

                check_eq(sscanf(hex + 2 * i, "%2x", &byte), 1);
                ret->bytes[i] = (uint8_t) byte;
        }
}

/* Checks that `hash` is what the hex digits `hex` spell. */
static void check_hash(const uapi16_sha256_digest_t *hash, const char *hex) {
        uapi16_sha256_digest_t expected;

        unhex(hex, &expected);
        check_eq(memcmp(hash, &expected, sizeof(expected)), 0);
}

/* A set of features of a test, which C has no type for: feature f is
 * bit f of `bits`. It has room for every feature, and for numbers past the
 * last one that a test asks an object for, up to FEATURES_MAX. */
typedef struct {
        uint64_t bits;
} features_t;

/* The bit of the feature `feature` in a set of a test. */
static uint64_t feature_bit(uapi16_feature_t feature) {
        check(feature < FEATURES_MAX);
        return UINT64_C(1) << feature;
}

/* The `n` features at `list` as a set of a test. An entry that is
 * UAPI16_FEATURE_NONE is no feature of it. */
static features_t features_listed(const uapi16_feature_t *list, size_t n) {
        features_t features = { 0 };

        for (size_t i = 0; i < n; i++)
                if (list[i] != UAPI16_FEATURE_NONE)
                        features.bits |= feature_bit(list[i]);
        return features;
}

/* The features that follow as a set of a test: what it expects of an
 * object, or passes to one. UAPI16_FEATURE_NONE among them is no feature. */
#define FEATURES(...)                                                                              \
        features_listed((const uapi16_feature_t[]) { __VA_ARGS__ },                                \
                        sizeof((const uapi16_feature_t[]) { __VA_ARGS__ }) / sizeof(uapi16_feature_t))

/* No features as a set of a test. */
static features_t features_none(void) {
        return (features_t) { 0 };
}

/* The set `features` with the features of `more` as well. */
static features_t features_with(features_t features, features_t more) {
        features.bits |= more.bits;
        return features;
}

/* The set `features` with the features that follow as well. */
#define WITH(features, ...) features_with(features, FEATURES(__VA_ARGS__))

/* The flags `stated_` and `set_`, as uapi16_flags_t has them. */
#define FLAGS(stated_, set_) ((uapi16_flags_t) { .stated = (stated_), .set = (set_) })

/* The set `features` without the feature `feature`. */
static features_t features_without(features_t features, uapi16_feature_t feature) {
        features.bits &= ~feature_bit(feature);
        return features;
}

/* Whether the set `features` has the feature `feature`. No set has a
 * number it has no room for. */
static bool features_has(features_t features, uapi16_feature_t feature) {
        return feature < FEATURES_MAX && (features.bits & feature_bit(feature));
}

/* The features from `first` to `last`. */
static features_t features_from(uapi16_feature_t first, uapi16_feature_t last) {
        features_t features = { 0 };

        check(first != UAPI16_FEATURE_NONE && first <= last);
        for (uapi16_feature_t feature = first; feature <= last; feature++)
                features.bits |= feature_bit(feature);
        return features;
}

/* Every feature of a tree of files, every feature of partitions, and both. */
#define FEATURES_OF_TREES features_from(FIRST_FEATURE_OF_TREES, LAST_FEATURE_OF_TREES)
#define FEATURES_OF_PARTITIONS features_from(FIRST_FEATURE_OF_PARTITIONS, LAST_FEATURE_OF_PARTITIONS)
#define EVERY_FEATURE features_from(FIRST_FEATURE_OF_TREES, LAST_FEATURE_OF_PARTITIONS)

/* Checks that the sets `a` and `b` have the same features. */
static void check_same_features(features_t a, features_t b) {
        check_eq(a.bits, b.bits);
}

/* Checks that the root `root` records the features of `expected` and no
 * other, asked for one by one: every number up to more than there are
 * features, so a number that is no feature as well, which no root records.
 * NULL records none. */
static void check_recorded(const uapi16_file_object *root, features_t expected) {
        for (uapi16_feature_t feature = UAPI16_FEATURE_NONE; feature < FEATURES_MAX; feature++)
                check_eq(uapi16_file_object_has_feature(root, feature), features_has(expected, feature));
        check(!uapi16_file_object_has_feature(root, (uapi16_feature_t) UINT_MAX));
}

/* The same for the features whose fields the object `o` has. */
static void check_stated(const uapi16_file_object *o, features_t expected) {
        for (uapi16_feature_t feature = UAPI16_FEATURE_NONE; feature < FEATURES_MAX; feature++)
                check_eq(uapi16_file_object_has_stated_feature(o, feature), features_has(expected, feature));
        check(!uapi16_file_object_has_stated_feature(o, (uapi16_feature_t) UINT_MAX));
}

/* Checks that the report `report` says that the walk dropped the features
 * of `expected` and no other, asked for one by one. NULL says that it
 * dropped none. */
static void check_dropped(const uapi16_manifest_report *report, features_t expected) {
        for (uapi16_feature_t feature = UAPI16_FEATURE_NONE; feature < FEATURES_MAX; feature++)
                check_eq(uapi16_manifest_report_feature_dropped(report, feature), features_has(expected, feature));
        check(!uapi16_manifest_report_feature_dropped(report, (uapi16_feature_t) UINT_MAX));
}

/* The features the root `root` records, asked for one by one, as a set
 * of a test. */
static features_t recorded_by(const uapi16_file_object *root) {
        features_t features = { 0 };

        for (uapi16_feature_t f = uapi16_feature_next(UAPI16_FEATURE_NONE); f != UAPI16_FEATURE_NONE;
             f = uapi16_feature_next(f))
                if (uapi16_file_object_has_feature(root, f))
                        features.bits |= feature_bit(f);
        return features;
}

/* Whether the object `o` has the fields of the feature `feature`. */
static bool states(const uapi16_file_object *o, uapi16_feature_t feature) {
        return uapi16_file_object_has_stated_feature(o, feature);
}

/* Checks that the objects `a` and `b` have the fields of the same
 * features. */
static void check_same_stated(const uapi16_file_object *a, const uapi16_file_object *b) {
        for (uapi16_feature_t feature = UAPI16_FEATURE_NONE; feature < FEATURES_MAX; feature++)
                check_eq(states(a, feature), states(b, feature));
}

/* The features of the set `features` as a list in `list`, lowest first.
 * Returns how many there are. */
static size_t list_of(features_t features, uapi16_feature_t list[static FEATURES_MAX]) {
        size_t n = 0;

        for (uapi16_feature_t f = 1; f < FEATURES_MAX; f++)
                if (features_has(features, f))
                        list[n++] = f;
        return n;
}

/* uapi16_manifest_options_set_features() for the features of a set of a
 * test. */
static int set_features(uapi16_manifest_options *o, features_t features) {
        uapi16_feature_t list[FEATURES_MAX];

        return uapi16_manifest_options_set_features(o, list, list_of(features, list));
}

/* uapi16_file_object_set_features() for the features of a set of a test. */
static int set_root_features(uapi16_file_object *o, features_t features) {
        uapi16_feature_t list[FEATURES_MAX];

        return uapi16_file_object_set_features(o, list, list_of(features, list));
}

/* uapi16_file_object_retain_features() for the features of a set of a
 * test. */
static int retain_features(uapi16_file_object *o, features_t features) {
        uapi16_feature_t list[FEATURES_MAX];

        return uapi16_file_object_retain_features(o, list, list_of(features, list));
}

/* The name of the rule of the specification that the error `e` is about,
 * or NULL for an error about none. */
static const char *problem_name(const uapi16_error *e) {
        return uapi16_manifest_problem_name(uapi16_error_manifest_problem(e));
}

/*
 * Checks that the call that returned `r` failed with the error `e` of the
 * kind `kind` and the errno `error`, about `path`, and that the error says
 * nothing a caller did not ask to be checked.
 */
#define CHECK_HARDLINK_PATH (1 << 0)
#define CHECK_FEATURE (1 << 1)
#define CHECK_NAME (1 << 2)
#define CHECK_FIELD (1 << 3)
#define CHECK_RECORD (1 << 4)
#define CHECK_PROBLEM (1 << 5)
static void check_error(int r, const uapi16_error *e, uapi16_error_kind_t kind, int error, const char *path,
                        unsigned other) {
        size_t size = 1;

        check_eq(r, -error);
        check(e);
        check_eq(uapi16_error_kind(e), kind);
        check_eq(uapi16_error_errno(e), error);
        if (path)
                check_str(uapi16_error_path(e), path);
        else
                check(!uapi16_error_path(e));
        if (!(other & CHECK_HARDLINK_PATH))
                check(!uapi16_error_hardlink_path(e));
        if (!(other & CHECK_FEATURE))
                check_eq(uapi16_error_feature(e), UAPI16_FEATURE_NONE);
        if (!(other & CHECK_NAME)) {
                check_eq(uapi16_error_name_problem(e), 0);
                check(!uapi16_error_raw_name(e, &size));
                check_eq(size, 0);
        }
        if (!(other & CHECK_FIELD))
                check(!uapi16_error_field(e));
        if (!(other & CHECK_RECORD)) {
                uint64_t record = 77;

                check_eq(uapi16_error_record_number(e, &record), -ENODATA);
                check_eq(record, 77);
        }
        if (!(other & CHECK_PROBLEM))
                check_eq(uapi16_error_manifest_problem(e), 0);
}

/* Checks that the error `e` is about the record `record` of a manifest,
 * of which the root is record 0. */
static void check_record(const uapi16_error *e, uint64_t record) {
        uint64_t got = UINT64_MAX;

        check_eq(uapi16_error_record_number(e, &got), 0);
        check_eq(got, record);
}

/* What a call with something missing or unknown fails with, and one on an
 * object of the parent in the child of a fork(), which says so. */
static void check_misuse(int r, uapi16_error **e, int error) {
        check_error(r, *e, UAPI16_ERROR_INVALID_ARGUMENT, error, NULL, 0);
        if (error == ECHILD)
                check_str(uapi16_error_message(*e),
                          "the object is one of another process: the child of a fork() can't use an object of "
                          "its parent");
        else
                check(*uapi16_error_message(*e));
        *e = uapi16_error_free(*e);
        check(!*e);
}

/* What a call fails with on an object that takes nothing more. */
static void check_ended(int r, uapi16_error **e) {
        check_error(r, *e, UAPI16_ERROR_ENDED, ESTALE, NULL, 0);
        check_str(uapi16_error_message(*e),
                  "the object accepts no further calls: it is finished, or a write, a walk or its callback "
                  "failed");
        *e = uapi16_error_free(*e);
        check(!*e);
}

/* What a call fails with on a writer of records that a write or its
 * callback ended at the record `record` of the file `path`, or of no file
 * for NULL: UAPI16_ERROR_ENDED about that record and that file, which says
 * what the write failed with, `failed`, unless that is NULL. */
static void check_write_ended(int r, uapi16_error **e, uint64_t record, const char *path, const char *failed) {
        check_error(r, *e, UAPI16_ERROR_ENDED, ESTALE, path, CHECK_RECORD);
        check_record(*e, record);
        check(!failed || strstr(uapi16_error_message(*e), failed));
        *e = uapi16_error_free(*e);
        check(!*e);
}

/* The record of an error that is about none. */
#define NO_RECORD UINT64_MAX

/* What a call fails with on a reader that a read ended with an error that
 * said `failed` behind its record, about the record `record`, or about none
 * for NO_RECORD, and about the file `path`: UAPI16_ERROR_ENDED about the
 * same, which names them first and says what the read failed with. */
static void check_read_ended(int r, uapi16_error **e, uint64_t record, const char *path, const char *failed) {
        _cleanup_(freep) char *message = NULL;

        check_error(r, *e, UAPI16_ERROR_ENDED, ESTALE, path, record == NO_RECORD ? 0 : CHECK_RECORD);
        if (record == NO_RECORD)
                check(asprintf(&message, "an earlier read failed: %s", failed) > 0);
        else if (path && *path)
                check(asprintf(&message, "manifest record %" PRIu64 " (%s): an earlier read failed: %s", record, path,
                               failed) > 0);
        else
                check(asprintf(&message, "manifest record %" PRIu64 ": an earlier read failed: %s", record,
                               failed) > 0);
        if (record != NO_RECORD)
                check_record(*e, record);
        check_str(uapi16_error_message(*e), message);
        *e = uapi16_error_free(*e);
        check(!*e);
}

/*
 * What a call fails with that a manifest or a file object is refused by: an
 * error of the kind UAPI16_ERROR_MANIFEST that names the rule `problem`. It
 * is about the file `path`, or about no file, and about the field `field`,
 * or about no field.
 */
static void check_refused(int r, uapi16_error **e, const char *problem, const char *path,
                          const char *field) {
        check_error(r, *e, UAPI16_ERROR_MANIFEST, EBADMSG, path, CHECK_FIELD | CHECK_RECORD | CHECK_PROBLEM);
        check(*uapi16_error_message(*e));
        check_str(problem_name(*e), problem);
        if (field)
                check_str(uapi16_error_field(*e), field);
        else
                check(!uapi16_error_field(*e));
        *e = uapi16_error_free(*e);
        check(!*e);
}

/*
 * A tree with a directory, files, a hard link, a symbolic link and a FIFO:
 * three regular files of 5 bytes each, two directories with the root, and
 * two other files.
 */
static int make_tree(const char *name) {
        int fd = make_dir(tmp_fd, name);
        _cleanup_(closep) int a = make_dir(fd, "a");

        make_file(a, "file", "hello");
        make_file(fd, "linked", "twice");
        check_eq(linkat(fd, "linked", a, "linked-too", 0), 0);
        check_eq(symlinkat("a", fd, "link"), 0);
        check_eq(mkfifoat(fd, "fifo", 0600), 0);
        return fd;
}

/* A list of extended attributes that has none: a pointer that is not
 * NULL, with the count 0. */
static const uapi16_xattr_t no_xattrs[1];

/* user_xattr_of() into a pointer each for the name, the value
 * and its size, as most tests check them. Each can be NULL, and nothing is
 * stored where the call fails. */
static int user_xattr_of(const uapi16_file_object *o, size_t i, const char **ret_name, const void **ret_value,
                         size_t *ret_size) {
        uapi16_xattr_t xattr;
        int r;

        r = uapi16_file_object_user_xattr(o, i, &xattr);
        if (r < 0)
                return r;
        if (ret_name)
                *ret_name = xattr.name;
        if (ret_value)
                *ret_value = xattr.value;
        if (ret_size)
                *ret_size = xattr.size;
        return r;
}

/* http_header_of() into a pointer each for the name and the
 * value. Either can be NULL, and nothing is stored where the call fails. */
static int http_header_of(const uapi16_contents_object *c, size_t i, const char **ret_name, const char **ret_value) {
        uapi16_http_header_t header;
        int r;

        r = uapi16_contents_object_http_header(c, i, &header);
        if (r < 0)
                return r;
        if (ret_name)
                *ret_name = header.name;
        if (ret_value)
                *ret_value = header.value;
        return r;
}

/* Options as uapi16_manifest_options_new() makes them. */
static uapi16_manifest_options *make_options(void) {
        uapi16_manifest_options *o = NULL;

        check_eq(uapi16_manifest_options_new(&o), 0);
        check(o);
        return o;
}

/* A computation that has taken no data yet. */
static uapi16_sha256_context *make_sha256(void) {
        uapi16_sha256_context *s = NULL;

        check_eq(uapi16_sha256_context_new(&s), 0);
        check(s);
        return s;
}

/* A file object for `name` that says nothing else. */
static uapi16_file_object *make_object(const char *name) {
        uapi16_file_object *o = NULL;

        check_eq(uapi16_file_object_new(name, &o, NULL), 0);
        check(o);
        return o;
}

/* A new root that records `features`, and declares the code point order,
 * as every new root does. */
static uapi16_file_object *make_root(features_t features) {
        uapi16_file_object *o = make_object("");

        check_eq(set_root_features(o, features), 0);
        return o;
}

/* A file object for the regular file `name` with the data "hello": its size
 * and its hash. */
static uapi16_file_object *make_hello(const char *name) {
        uapi16_file_object *o = make_object(name);
        uapi16_sha256_digest_t hash;

        unhex(SHA256_OF_HELLO, &hash);
        check_eq(uapi16_file_object_set_size(o, strlen("hello")), 0);
        check_eq(uapi16_file_object_set_sha256(o, &hash), 0);
        return o;
}

/* A contents object that names the file `file` next to the manifest, and
 * says nothing else. NULL names none. */
static uapi16_contents_object *make_contents(const char *file) {
        uapi16_contents_object *c = NULL;

        check_eq(uapi16_contents_object_new(&c), 0);
        check(c);
        if (file)
                check_eq(uapi16_contents_object_set_file(c, file, NULL), 0);
        return c;
}

/* Gives `o` one contents object, which says that the data is in the file
 * `file` next to the manifest, in place of those it has. A name that is
 * none fails as it does for uapi16_contents_object_set_file(), and leaves
 * `o` as it was. */
static int set_contents_file(uapi16_file_object *o, const char *file, uapi16_error **reterr) {
        _cleanup_(uapi16_contents_object_freep) uapi16_contents_object *c = make_contents(NULL);
        int r;

        r = uapi16_contents_object_set_file(c, file, reterr);
        if (r < 0)
                return r;
        return uapi16_file_object_set_contents(o, &c, 1);
}

/* Gives `o` one contents object, which says that the data is the `size`
 * bytes at `data`, which the manifest carries, in place of those it has. */
static int set_literal(uapi16_file_object *o, const void *data, size_t size) {
        _cleanup_(uapi16_contents_object_freep) uapi16_contents_object *c = make_contents(NULL);
        int r;

        r = uapi16_contents_object_set_literal(c, data, size);
        if (r < 0)
                return r;
        return uapi16_file_object_set_contents(o, &c, 1);
}

/* A symbolic link `name` to `target`. */
static uapi16_file_object *make_link(const char *name, const char *target) {
        uapi16_file_object *o = make_object(name);

        check_eq(uapi16_file_object_set_type(o, S_IFLNK), 0);
        check_eq(uapi16_file_object_set_symlink_target(o, target, strlen(target)), 0);
        return o;
}

/* Checks that the first contents object of `o` says that the data is in
 * the file `file`, from `offset` on. NULL is no contents object at all. */
static void check_contents_file(const uapi16_file_object *o, const char *file, uint64_t offset) {
        const uapi16_contents_object *c = NULL;
        size_t count = 77;
        uint64_t got = 77;

        check_eq(uapi16_file_object_contents(o, &count), 0);
        if (!file) {
                check_eq(count, 0);
                return;
        }
        check_eq(uapi16_file_object_contents_object(o, 0, &c), 0);
        check_str(file_of(c), file);
        check_eq(uapi16_contents_object_offset(c, &got), 0);
        check_eq(got, offset);
}

/* A writer for the options `o`, which writes nowhere a test looks. */
static uapi16_manifest_writer *open_writer(const uapi16_manifest_options *o) {
        uapi16_manifest_writer *w = NULL;

        check_eq(uapi16_manifest_writer_open(o, null_fd, &w, NULL), 0);
        check(w);
        return w;
}

/* Finishes the writer `w` and checks how many regular files, directories
 * and other files it lists. */
static void check_listed(uapi16_manifest_writer *w, uint64_t files, uint64_t directories, uint64_t others) {
        _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *report = NULL;

        check_eq(uapi16_manifest_writer_finish(w, &report, NULL), 0);
        check_eq(files_of(report), files);
        check_eq(directories_of(report), directories);
        check_eq(others_of(report), others);
}

/* A reader of the manifest the file `fd` holds, from its start, which read
 * the root. Whoever calls this leaves `fd` alone until the reader is
 * freed. */
static uapi16_reader *open_reader(int fd) {
        uapi16_reader *reader = NULL;
        uapi16_file_object *none = NULL;

        check_eq(lseek(fd, 0, SEEK_SET), 0);
        check_eq(uapi16_reader_open(fd, &reader, NULL), 0);
        check(reader);
        check_eq(uapi16_reader_next(reader, &none, NULL), UAPI16_READ_ROOT);
        check(!none);
        return reader;
}

/* Checks that the options `o` record the features of `expected` and no
 * other: a manifest that a manifest writer writes for them records
 * them. */
static void check_options(const uapi16_manifest_options *o, features_t expected) {
        _cleanup_(closep) int fd = scratch_file();
        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *w = NULL;
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;

        check_eq(uapi16_manifest_writer_open(o, fd, &w, NULL), 0);
        check_eq(uapi16_manifest_writer_finish(w, NULL, NULL), 0);
        reader = open_reader(fd);
        check_recorded(root_of(reader), expected);
}

/* Reads the root of the manifest of `reader`, which uapi16_reader_next()
 * returns first. It leaves where a read stores an object as it is. */
static void read_root(uapi16_reader *reader) {
        uapi16_file_object *none = NULL;

        check_eq(uapi16_reader_next(reader, &none, NULL), UAPI16_READ_ROOT);
        check(!none);
}

/* What the first read of `reader` returns, with its error in `e`: there a
 * reader finds a manifest that is none, and the error of its input. */
static int read_first(uapi16_reader *reader, uapi16_error **e) {
        uapi16_file_object *none = NULL;
        int r = uapi16_reader_next(reader, &none, e);

        check(!none);
        return r;
}

/* What the callback of a reader took of the signed part: every piece, one
 * after the other, and how many pieces there were. It fails the piece with
 * the number `fail_at`, counting from 1, with `returns`. */
struct pieces {
        char bytes[64 * 1024];
        size_t size, count, fail_at;
        int returns;
};

/* A callback that keeps every piece in the struct pieces at `userdata`,
 * and holds it to what a piece is: not empty, and no larger than a
 * record. */
static int keep_piece(const void *data, size_t size, void *userdata) {
        struct pieces *p = userdata;

        check(data && size > 0 && size <= UAPI16_RECORD_SIZE_MAX);
        if (++p->count == p->fail_at)
                return p->returns;
        check(p->size + size <= sizeof(p->bytes));
        memcpy(p->bytes + p->size, data, size);
        p->size += size;
        /* A number that is not negative is no failure, whatever it is. */
        return (int) (p->count % 3);
}

/* A callback that hashes every piece with the uapi16_sha256_context at
 * `userdata`, as mkfs.erofs does for the UUID of an image. */
static int hash_piece(const void *data, size_t size, void *userdata) {
        return uapi16_sha256_context_update(userdata, data, size);
}

/* The next file object of `reader`, which has the name `name`. */
static uapi16_file_object *next_object(uapi16_reader *reader, const char *name) {
        uapi16_file_object *o = NULL;

        check_eq(uapi16_reader_next(reader, &o, NULL), UAPI16_READ_FILE);
        check(o);
        check_str(name_of(o), name);
        return o;
}

/* Checks that the manifest of `reader` ends here, without signature
 * objects. */
static void check_ends(uapi16_reader *reader) {
        uapi16_file_object *o = NULL;

        check_eq(uapi16_reader_next(reader, &o, NULL), UAPI16_READ_END);
}

/* What uapi16_writer_open(), uapi16_writer_set_signed_part_fn() where `fn`
 * is not NULL, and uapi16_writer_begin() do together, for the tests of what
 * a writer writes once it began: returns what the first of them that fails
 * returns, with its error in `e`, and stores the writer in `ret_writer` only
 * where they all worked. */
static int new_and_begin(int fd, const uapi16_file_object *root, uapi16_signed_part_fn_t fn, void *userdata,
                         uapi16_writer **ret_writer, uapi16_error **e) {
        uapi16_writer *w = NULL;
        int r;

        r = uapi16_writer_open(fd, ret_writer ? &w : NULL, e);
        if (r < 0)
                return r;
        if (fn)
                r = uapi16_writer_set_signed_part_fn(w, fn, userdata);
        if (r >= 0)
                r = uapi16_writer_begin(w, root, e);
        if (r < 0) {
                uapi16_writer_free(w);
                return r;
        }
        *ret_writer = w;
        return r;
}

/* What uapi16_writer_open() and uapi16_writer_begin_signatures() do
 * together, for a writer without a callback, as new_and_begin() has it. */
static int new_behind(int fd, uapi16_writer **ret_writer, uapi16_error **e) {
        uapi16_writer *w = NULL;
        int r;

        r = uapi16_writer_open(fd, ret_writer ? &w : NULL, e);
        if (r < 0)
                return r;
        r = uapi16_writer_begin_signatures(w, e);
        if (r < 0) {
                uapi16_writer_free(w);
                return r;
        }
        *ret_writer = w;
        return r;
}

/* A writer of records that writes to `fd` and begins with the root `root`,
 * or with a new one for NULL. Whoever calls this leaves `fd` alone until the
 * writer is freed, but for looking at its size. */
static uapi16_writer *begin_records(const uapi16_file_object *root, int fd) {
        uapi16_writer *w = NULL;

        check_eq(uapi16_writer_open(fd, &w, NULL), 0);
        check(w);
        check_eq(uapi16_writer_begin(w, root, NULL), 0);
        return w;
}

/* Where the two callbacks of a reader with a verifier note the pieces of the
 * signed part they take: 'o' in `order` for the callback of
 * uapi16_reader_set_signed_part_fn(), whose bytes go to `own`, and 'v' for
 * the one of the verifier. The own one fails its piece `fail_at`, which
 * counts from 1, with -EPERM. */
struct piece_log {
        char order[256], own[4096];
        size_t n, own_size, own_pieces, fail_at;
};

/* The callback of uapi16_reader_set_signed_part_fn() of the test of the
 * pair. */
static int log_own(const void *data, size_t size, void *userdata) {
        struct piece_log *log = userdata;

        if (++log->own_pieces == log->fail_at)
                return -EPERM;
        check(log->n < sizeof(log->order) && log->own_size + size <= sizeof(log->own));
        log->order[log->n++] = 'o';
        memcpy(log->own + log->own_size, data, size);
        log->own_size += size;
        return 0;
}

/* What the verifier of a test keeps, which its callbacks get as userdata:
 * the signed part it took, and each signature object it judged, as
 * " MECHANISM:DATA" in `judged`. Its signed_part fails its piece `fail_at`,
 * which counts from 1, with -EPERM, and notes each piece in `log` as well,
 * where the test has one. Its verify judges as judge_verify() says. */
struct judge {
        char signed_part[4096], judged[1024];
        size_t signed_size, pieces, fail_at, judged_size;
        struct piece_log *log;
        bool four;
        unsigned signed_by;
};

/* The signed_part of a struct judge, which holds each piece to what a piece
 * is: not empty, and no larger than a record. */
static int judge_signed_part(const void *data, size_t size, void *userdata) {
        struct judge *j = userdata;

        check(size > 0 && size <= UAPI16_RECORD_SIZE_MAX);
        if (++j->pieces == j->fail_at)
                return -EPERM;
        check(j->signed_size + size <= sizeof(j->signed_part));
        memcpy(j->signed_part + j->signed_size, data, size);
        j->signed_size += size;
        if (j->log) {
                check(j->log->n < sizeof(j->log->order));
                j->log->order[j->log->n++] = 'v';
        }
        return 0;
}

/* The verify of a struct judge. It reads the signature object with the
 * getters and judges it by its data: "good" is UAPI16_VERDICT_VERIFIED and
 * "declined" UAPI16_VERDICT_DECLINED, "one" and "true" store 1, "nothing"
 * stores nothing, "positive" is UAPI16_VERDICT_VERIFIED with a return of 7,
 * "two" stores 2, which is no verdict, "EPERM" and "EINTR" fail with those,
 * and anything else is UAPI16_VERDICT_BAD. A verifier of four keys that all
 * have to sign, as the docs of uapi16_reader_set_verifier() have it, takes
 * "good" as a signature that holds by the key it names, of the one byte 1 to
 * 4, and says UAPI16_VERDICT_DECLINED for it until all four signed, and
 * UAPI16_VERDICT_VERIFIED for the one that completes them. */
static int judge_verify(const uapi16_signature_object *signature, void *userdata, uapi16_verdict_t *ret_verdict) {
        struct judge *j = userdata;
        const char *mechanism = NULL;
        const void *data = NULL, *key = NULL;
        size_t size = 0, key_size = 0;
        char text[32] = "";
        int n;

        check_eq(*ret_verdict, UAPI16_VERDICT_BAD);
        check_eq(uapi16_signature_object_mechanism(signature, &mechanism), 0);
        if (uapi16_signature_object_data(signature, &data, &size) == 0) {
                check(size < sizeof(text));
                memcpy(text, data, size);
        }
        n = snprintf(j->judged + j->judged_size, sizeof(j->judged) - j->judged_size, " %s:%s", mechanism, text);
        check(n > 0 && (size_t) n < sizeof(j->judged) - j->judged_size);
        j->judged_size += (size_t) n;
        if (j->four) {
                uint8_t by;

                if (strcmp(text, "good") != 0)
                        return 0;
                check_eq(uapi16_signature_object_key(signature, &key, &key_size), 0);
                check_eq(key_size, 1);
                by = *(const uint8_t *) key;
                if (by < 1 || by > 4) {
                        /* A signature by another key decides nothing. */
                        *ret_verdict = UAPI16_VERDICT_DECLINED;
                        return 0;
                }
                j->signed_by |= 1u << (by - 1);
                /* Good, but only the signature that completes the four
                 * decides. */
                *ret_verdict = j->signed_by == 0xf ? UAPI16_VERDICT_VERIFIED : UAPI16_VERDICT_DECLINED;
                return 0;
        }
        if (strcmp(text, "good") == 0)
                *ret_verdict = UAPI16_VERDICT_VERIFIED;
        else if (strcmp(text, "declined") == 0)
                *ret_verdict = UAPI16_VERDICT_DECLINED;
        else if (strcmp(text, "one") == 0)
                *ret_verdict = 1;
        else if (strcmp(text, "true") == 0)
                *ret_verdict = true;
        else if (strcmp(text, "positive") == 0) {
                *ret_verdict = UAPI16_VERDICT_VERIFIED;
                return 7;
        } else if (strcmp(text, "two") == 0)
                *ret_verdict = 2;
        else if (strcmp(text, "EPERM") == 0)
                return -EPERM;
        else if (strcmp(text, "EINTR") == 0)
                return -EINTR;
        else if (strcmp(text, "nothing") != 0)
                *ret_verdict = UAPI16_VERDICT_BAD;
        return 0;
}

/* The callbacks of a struct judge as one table, which every reader of the
 * tests shares, each with a struct judge of its own. */
static const uapi16_verifier_ops_t judge_ops = {
        .signed_part = judge_signed_part,
        .verify = judge_verify,
};

/* A file without a name that holds the manifest of a file object "a" and
 * the signature objects `signatures` behind it, up to NULL: each
 * "MECHANISM:DATA", or "MECHANISM:DATA:KEY" for one with the key of the one
 * byte KEY, a digit. */
static int signed_by(const char *const *signatures) {
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *a = make_object("a");
        _cleanup_(uapi16_writer_freep) uapi16_writer *w = NULL;
        int fd = scratch_file();

        w = begin_records(NULL, fd);
        check_eq(uapi16_writer_set_max_signatures(w, UINT64_MAX), 0);
        check_eq(uapi16_writer_write_file(w, a, NULL), 0);
        for (; *signatures; signatures++) {
                _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *s = NULL;
                _cleanup_(freep) char *mechanism = strdup(*signatures);
                char *data, *key;
                uint8_t by;

                check(mechanism);
                data = strchr(mechanism, ':');
                check(data);
                *data++ = 0;
                key = strchr(data, ':');
                if (key)
                        *key++ = 0;
                check_eq(uapi16_signature_object_new(mechanism, &s), 0);
                check_eq(uapi16_signature_object_set_data(s, data, strlen(data)), 0);
                if (key) {
                        by = (uint8_t) (*key - '0');
                        check_eq(uapi16_signature_object_set_key(s, &by, 1), 0);
                }
                check_eq(uapi16_writer_write_signature(w, s, NULL), 0);
        }
        check_eq(uapi16_writer_finish(w, NULL), 0);
        check_eq(lseek(fd, 0, SEEK_SET), 0);
        return fd;
}

/* Reads the manifest in `fd` with a reader whose verifier is `j` of the `n`
 * mechanisms `mechanisms`, with the verify flags `flags`, which passes over
 * the signature objects with uapi16_reader_next(), or reads them with
 * uapi16_reader_next_signature() where `handing_out` says so. Returns what
 * the read that ended it returned, with its error in `e`. A reader that
 * failed is ended, and never says -EAGAIN. */
static int judged(int fd, const char *const *mechanisms, size_t n, uapi16_verify_flags_t flags, bool handing_out,
                  struct judge *j, uapi16_error **e) {
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *s = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *o = NULL;
        int r;

        check_eq(lseek(fd, 0, SEEK_SET), 0);
        check_eq(uapi16_reader_open(fd, &reader, NULL), 0);
        check_eq(uapi16_reader_set_verifier(reader, mechanisms, n, &judge_ops, sizeof(judge_ops), j), 0);
        check_eq(uapi16_reader_set_verify_flags(reader, flags), 0);
        while ((r = uapi16_reader_next(reader, &o, e)) == UAPI16_READ_ROOT || r == UAPI16_READ_FILE)
                ;
        if (r == UAPI16_READ_SIGNATURES_BEGIN) {
                if (handing_out)
                        while ((r = uapi16_reader_next_signature(reader, &s, e)) == UAPI16_READ_SIGNATURE)
                                ;
                else
                        r = uapi16_reader_next(reader, &o, e);
        }
        if (r < 0) {
                check(r != -EAGAIN);
                check_eq(uapi16_reader_next(reader, &o, NULL), -ESTALE);
                check_eq(uapi16_reader_next_signature(reader, &s, NULL), -ESTALE);
        }
        return r;
}

/* The example of the description of the API: the manifest of a directory
 * in a new file. */
static int example(int out_dir_fd, int esp_fd, uint64_t *ret_files) {
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *w = NULL;
        _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *report = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        int r;

        r = set_features(o, FEATURES(DEFAULT_FEATURES, UAPI16_FEATURE_MTIME));
        if (r < 0)
                return r;

        r = uapi16_manifest_writer_create_at(o, out_dir_fd, "esp.manifest", &w, &e);
        if (r >= 0)
                r = uapi16_manifest_writer_add_tree(w, esp_fd, UAPI16_ADD_NONE, &e);
        if (r >= 0)
                r = uapi16_manifest_writer_finish(w, &report, &e);
        if (r < 0) {
                fprintf(stderr, "Failed to write the manifest, at '%s' in the tree: %s\n",
                        uapi16_error_path(e) ? uapi16_error_path(e) : "n/a", strerror(-r));
                return r;
        }

        /* A call that succeeds leaves reterr alone. */
        check(!e);
        *ret_files = files_of(report);
        return 0;
}

static void test_example(void) {
        _cleanup_(closep) int tree = make_tree("example"), out = make_dir(tmp_fd, "example-out");
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *report = NULL;
        _cleanup_(freep) char *created = NULL, *streamed = NULL, *again = NULL;
        size_t created_size, streamed_size, again_size;
        uint64_t files = 0;

        check_eq(example(out, tree, &files), 0);
        check_eq(files, 3);
        created = read_file(out, "esp.manifest", &created_size);
        check_manifest(created, created_size);
        check(strstr(created, "\"name\":\"a/linked-too\""));
        check(strstr(created, "\"mTimeNSec\""));

        /* The same manifest goes to a descriptor, and to a new file again. */
        check(o);
        check_eq(set_features(o, FEATURES(DEFAULT_FEATURES, UAPI16_FEATURE_MTIME)), 0);
        streamed = manifest_of(o, tree, UAPI16_ADD_NONE, &streamed_size);
        check_same(streamed, streamed_size, created, created_size);
        check_eq(create_manifest(o, out, "again", tree, UAPI16_ADD_NONE, &report, NULL), 0);
        check_eq(files_of(report), 3);
        again = read_file(out, "again", &again_size);
        check_same(again, again_size, created, created_size);

        /* A caller that does not want the report passes no pointer for it. */
        {
                _cleanup_(closep) int fd = scratch_file();
                _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
                _cleanup_(freep) char *written = NULL, *unreported = NULL;
                size_t size;

                check_eq(write_manifest(o, fd, tree, UAPI16_ADD_NONE, NULL, &e), 0);
                written = read_all(fd, &size);
                check_same(written, size, created, created_size);

                check_eq(create_manifest(o, out, "unreported", tree, UAPI16_ADD_NONE, NULL, NULL), 0);
                unreported = read_file(out, "unreported", &size);
                check_same(unreported, size, created, created_size);
                check(!e);
        }

        /* A new file that is synced holds the same manifest. Only a writer
         * of a new file syncs: with the options set, a manifest goes to a
         * descriptor as before. */
        {
                _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
                _cleanup_(freep) char *synced = NULL, *written = NULL;
                size_t size;

                check_eq(uapi16_manifest_options_set_sync(o, true), 0);
                check_eq(create_manifest(o, out, "synced", tree, UAPI16_ADD_NONE, NULL, &e), 0);
                synced = read_file(out, "synced", &size);
                check_same(synced, size, created, created_size);

                written = manifest_of(o, tree, UAPI16_ADD_NONE, &size);
                check_same(written, size, created, created_size);
                check_eq(uapi16_manifest_options_set_sync(o, false), 0);
                check(!e);
        }

        /* The file is made with the mode of any new file: read and write
         * for everybody, less what the umask takes away. */
        _cleanup_(closep) int plain_fd = openat(out, "plain", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0666);
        struct stat made, plain;
        check(plain_fd >= 0);
        check_eq(fstatat(out, "again", &made, 0), 0);
        check_eq(fstat(plain_fd, &plain), 0);
        check_eq(made.st_mode, plain.st_mode);
}

static void test_report(void) {
        _cleanup_(closep) int tree = make_tree("report"), fd = scratch_file();
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *report = NULL, *skipped = NULL;
        _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *listed = NULL;
        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *w = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *file = make_hello("d/file");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *alias = make_object("alias");
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        struct timespec times[2] = { { .tv_sec = -1 }, { .tv_sec = -1 } };
        uint64_t number = 77;

        check_eq(write_manifest(o, fd, tree, UAPI16_ADD_NONE, &report, &e), 0);
        check_eq(files_of(report), 3);
        check_eq(directories_of(report), 2);
        check_eq(others_of(report), 2);
        check_eq(bytes_of(report), 15);
        check_eq(entries_omitted_of(report), 0);
        check_eq(fields_omitted_of(report), 0);

        /* What is left out is counted: a name with a control character, and
         * a modification time before 1970. The volume serial number of a
         * file system that has none, which only FAT and exFAT have, is
         * not. */
        make_file(tree, "\001control", "");
        check_eq(utimensat(tree, "a/file", times, 0), 0);
        check_eq(set_features(o, FEATURES(DEFAULT_FEATURES, UAPI16_FEATURE_MTIME, UAPI16_FEATURE_FAT_SERIAL)), 0);
        empty(fd);
        check_eq(write_manifest(o, fd, tree, UAPI16_ADD_GRACEFUL, &skipped, &e), 0);
        check_eq(files_of(skipped), 3);
        check_eq(entries_omitted_of(skipped), 1);
        check_eq(fields_omitted_of(skipped), 1);

        /* The report of file objects counts each of them: two names of one
         * file are two files with the data of each, and the directory that
         * was not added and the root are directories. */
        check_eq(set_features(o, FEATURES(DEFAULT_FEATURES)), 0);
        w = open_writer(o);
        check_eq(uapi16_file_object_set_inode_token(file, 1), 0);
        check_eq(uapi16_manifest_writer_add_object(w, file, &e), 0);
        check_eq(uapi16_file_object_set_name(file, "other", &e), 0);
        check_eq(uapi16_manifest_writer_add_object(w, file, &e), 0);
        check_eq(uapi16_file_object_set_type(alias, S_IFLNK), 0);
        check_eq(uapi16_file_object_set_symlink_target(alias, "d", 1), 0);
        check_eq(uapi16_manifest_writer_add_object(w, alias, &e), 0);
        check_eq(uapi16_manifest_writer_finish(w, &listed, &e), 0);
        check_eq(files_of(listed), 2);
        check_eq(directories_of(listed), 2);
        check_eq(others_of(listed), 1);
        check_eq(bytes_of(listed), 10);
        check_eq(entries_omitted_of(listed), 0);
        check_eq(fields_omitted_of(listed), 0);
        check(!e);

        /* No report is none to count, and a count needs a pointer to be
         * stored in. A call that is not valid stores nothing. */
        check_eq(uapi16_manifest_report_files(NULL, &number), -EINVAL);
        check_eq(uapi16_manifest_report_directories(NULL, &number), -EINVAL);
        check_eq(uapi16_manifest_report_others(NULL, &number), -EINVAL);
        check_eq(uapi16_manifest_report_bytes(NULL, &number), -EINVAL);
        check_eq(uapi16_manifest_report_entries_omitted(NULL, &number), -EINVAL);
        check_eq(uapi16_manifest_report_fields_omitted(NULL, &number), -EINVAL);
        check_eq(number, 77);
        check_eq(uapi16_manifest_report_files(listed, NULL), -EINVAL);
        check_eq(uapi16_manifest_report_directories(listed, NULL), -EINVAL);
        check_eq(uapi16_manifest_report_others(listed, NULL), -EINVAL);
        check_eq(uapi16_manifest_report_bytes(listed, NULL), -EINVAL);
        check_eq(uapi16_manifest_report_entries_omitted(listed, NULL), -EINVAL);
        check_eq(uapi16_manifest_report_fields_omitted(listed, NULL), -EINVAL);

        /* Freeing returns NULL, and takes NULL. */
        report = uapi16_manifest_report_free(report);
        check(!report);
        check(!uapi16_manifest_report_free(NULL));
}

static void test_options(void) {
        static const uapi16_feature_t for_partitions[] = {
                UAPI16_FEATURE_GPT_LABEL,     UAPI16_FEATURE_GPT_UUID,  UAPI16_FEATURE_GPT_TYPE_UUID,
                UAPI16_FEATURE_GPT_DISK_UUID, UAPI16_FEATURE_GPT_FLAGS, UAPI16_FEATURE_GPT_FLAG_NO_AUTO,
                UAPI16_FEATURE_GPT_FLAG_GROW_FILE_SYSTEM,
        };
        static const uapi16_feature_t twice[] = { UAPI16_FEATURE_MTIME, UAPI16_FEATURE_SIZE, UAPI16_FEATURE_MTIME };
        /* Numbers that are no feature of any library, and features of a
         * later library. */
        static const unsigned no_features[] = { UAPI16_FEATURE_NONE, (unsigned) INT_MAX + 1, UINT_MAX };
        static const unsigned later_features[] = { NO_FEATURE, 64, INT_MAX };
        _cleanup_(closep) int out = make_dir(tmp_fd, "options-out");
        _cleanup_(closep) int fd = scratch_file(), written = scratch_file();
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *added = make_options();
        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *kept = NULL;
        _cleanup_(uapi16_writer_freep) uapi16_writer *records = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *file = make_hello("file"), *root = NULL;
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        /* Features that a manifest records without a root, which says
         * nothing of the rest of them. */
        const features_t recorded =
                FEATURES(DEFAULT_FEATURES, UAPI16_FEATURE_MTIME, UAPI16_FEATURE_USER_NAME, UAPI16_FEATURE_FS_UUID);
        features_t all = features_none();
        struct stat st;

        check(o);

        /* New options record the default features. A list takes their
         * place: every feature, the same one twice, or none at all, which
         * NULL and a count of 0 are as well. */
        check_options(o, FEATURES(DEFAULT_FEATURES));
        check_eq(set_features(o, EVERY_FEATURE), 0);
        check_eq(set_features(o, recorded), 0);
        check_options(o, recorded);
        check_eq(uapi16_manifest_options_set_features(o, twice, ELEMENTSOF(twice)), 0);
        check_options(o, FEATURES(UAPI16_FEATURE_MTIME, UAPI16_FEATURE_SIZE));
        check_eq(uapi16_manifest_options_set_features(o, NULL, ELEMENTSOF(twice)), 0);
        check_options(o, features_none());
        check_eq(set_features(o, FEATURES(UAPI16_FEATURE_MODE)), 0);
        check_eq(uapi16_manifest_options_set_features(o, twice, 0), 0);
        check_options(o, features_none());
        check_eq(set_features(o, features_none()), 0);
        check_options(o, features_none());
        check_eq(set_features(NULL, FEATURES(DEFAULT_FEATURES)), -EINVAL);
        check_eq(uapi16_manifest_options_set_features(NULL, NULL, 0), -EINVAL);

        /* A number that is no feature of any library is not valid, wherever
         * it is in the list, and neither is a count of more features than
         * memory holds. A feature this library doesn't have is one of a
         * later library, which fails after that, and is the first entry
         * that has no name. Either changes nothing. A feature that is off
         * anyway can be taken out. */
        check_eq(set_features(o, recorded), 0);
        for (size_t i = 0; i < ELEMENTSOF(no_features); i++) {
                uapi16_feature_t none = (uapi16_feature_t) no_features[i];
                uapi16_feature_t list[] = { UAPI16_FEATURE_MODE, NO_FEATURE, none };

                check_eq(uapi16_manifest_options_set_features(o, list, ELEMENTSOF(list)), -EINVAL);
                check_eq(uapi16_manifest_options_add_feature(o, none), -EINVAL);
                check_eq(uapi16_manifest_options_remove_feature(o, none), -EINVAL);
        }
        for (size_t i = 0; i < ELEMENTSOF(later_features); i++) {
                uapi16_feature_t later = (uapi16_feature_t) later_features[i];
                uapi16_feature_t list[] = { UAPI16_FEATURE_MODE, later };

                check_eq(uapi16_manifest_options_set_features(o, list, ELEMENTSOF(list)), -EOPNOTSUPP);
                check(uapi16_feature_name(list[0]));
                check(!uapi16_feature_name(list[1]));
                check_eq(uapi16_manifest_options_add_feature(o, later), -EOPNOTSUPP);
                check_eq(uapi16_manifest_options_remove_feature(o, later), 0);
        }
        for (size_t i = 0; i < ELEMENTSOF(too_many_features); i++)
                check_eq(uapi16_manifest_options_set_features(o, twice, too_many_features[i]), -EINVAL);
        check_options(o, recorded);

        /* One feature at a time, on top of the default features of new
         * options. Each call comes again and changes nothing more. */
        check_eq(uapi16_manifest_options_add_feature(added, UAPI16_FEATURE_MTIME), 0);
        check_eq(uapi16_manifest_options_add_feature(added, UAPI16_FEATURE_MTIME), 0);
        check_eq(uapi16_manifest_options_remove_feature(added, UAPI16_FEATURE_MODE), 0);
        check_eq(uapi16_manifest_options_remove_feature(added, UAPI16_FEATURE_MODE), 0);
        check_eq(uapi16_manifest_options_remove_feature(added, UAPI16_FEATURE_USER_XATTR), 0);
        check_options(added, features_without(FEATURES(DEFAULT_FEATURES, UAPI16_FEATURE_MTIME), UAPI16_FEATURE_MODE));
        check_eq(uapi16_manifest_options_add_feature(NULL, UAPI16_FEATURE_MTIME), -EINVAL);
        check_eq(uapi16_manifest_options_remove_feature(NULL, UAPI16_FEATURE_MTIME), -EINVAL);

        /* Syncing is turned on and off. */
        check_eq(uapi16_manifest_options_set_sync(o, true), 0);
        check_eq(uapi16_manifest_options_set_sync(o, false), 0);
        check_eq(uapi16_manifest_options_set_sync(NULL, true), -EINVAL);

        /* Which files the manifest lists, which a value of a later library
         * does not change. */
        check_eq(uapi16_manifest_options_set_complete(o, UAPI16_COMPLETE_NO_DIR), 0);
        check_eq(uapi16_manifest_options_set_complete(o, UAPI16_COMPLETE_NO), 0);
        check_eq(uapi16_manifest_options_set_complete(o, UAPI16_COMPLETE_YES), 0);
        check_eq(uapi16_manifest_options_set_complete(o, 3), -EOPNOTSUPP);
        check_eq(uapi16_manifest_options_set_complete(NULL, UAPI16_COMPLETE_YES), -EINVAL);

        /* The features of partitions are no features of a tree: options
         * take them in a list and one at a time, nothing is made for them,
         * and the error says which one it is. */
        for (size_t i = 0; i < ELEMENTSOF(for_partitions); i++) {
                uapi16_manifest_writer *w = NULL;
                uapi16_error *e = NULL;
                int r;

                all = WITH(all, for_partitions[i]);
                if (i % 2) {
                        r = set_features(o, FEATURES(DEFAULT_FEATURES, for_partitions[i]));
                } else {
                        check_eq(set_features(o, FEATURES(DEFAULT_FEATURES)), 0);
                        r = uapi16_manifest_options_add_feature(o, for_partitions[i]);
                }
                check_eq(r, 0);

                r = uapi16_manifest_writer_create_at(o, out, "m", &w, &e);
                check_error(r, e, UAPI16_ERROR_INVALID_ARGUMENT, EINVAL, NULL, CHECK_FEATURE);
                check_eq(uapi16_error_feature(e), for_partitions[i]);
                e = uapi16_error_free(e);
                check(!e);

                r = uapi16_manifest_writer_open(o, fd, &w, &e);
                check_error(r, e, UAPI16_ERROR_INVALID_ARGUMENT, EINVAL, NULL, CHECK_FEATURE);
                check_eq(uapi16_error_feature(e), for_partitions[i]);
                e = uapi16_error_free(e);

                check(!w);
        }
        check_same_features(all, FEATURES_OF_PARTITIONS);
        check_eq(fstatat(out, "m", &st, 0), -1);
        check_eq(size_of(fd), 0);

        /* A writer that was made with options does not need them any more,
         * and a writer of records does not need its root: each writes what
         * it was given when it was made. */
        check_eq(set_features(o, FEATURES(UAPI16_FEATURE_SIZE, UAPI16_FEATURE_SHA256)), 0);
        check_eq(uapi16_manifest_writer_open(o, fd, &kept, NULL), 0);
        root = make_root(FEATURES(UAPI16_FEATURE_SIZE, UAPI16_FEATURE_SHA256));
        records = begin_records(root, written);
        check_eq(set_features(o, FEATURES(UAPI16_FEATURE_MODE)), 0);
        check_eq(set_root_features(root, FEATURES(UAPI16_FEATURE_MODE)), 0);
        check_eq(uapi16_file_object_set_order(root, UAPI16_ORDER_NONE), 0);
        o = uapi16_manifest_options_free(o);
        root = uapi16_file_object_free(root);
        check(!o && !root);
        check_eq(uapi16_manifest_writer_add_object(kept, file, NULL), 0);
        check_eq(uapi16_manifest_writer_finish(kept, NULL, NULL), 0);
        check_eq(uapi16_writer_write_file(records, file, NULL), 0);
        check_eq(uapi16_writer_finish(records, NULL), 0);
        kept = uapi16_manifest_writer_free(kept);
        records = uapi16_writer_free(records);
        reader = open_reader(fd);
        check_recorded(root_of(reader), FEATURES(UAPI16_FEATURE_SIZE, UAPI16_FEATURE_SHA256));
        reader = uapi16_reader_free(reader);
        reader = open_reader(written);
        check_recorded(root_of(reader), FEATURES(UAPI16_FEATURE_SIZE, UAPI16_FEATURE_SHA256));

        /* Options need a pointer to be stored in. Freeing returns NULL, and
         * takes NULL. */
        check_eq(uapi16_manifest_options_new(NULL), -EINVAL);
        check(!uapi16_manifest_options_free(NULL));
}

static void test_misuse(void) {
        static const uint64_t no_flags[] = { UINT64_C(1) << 3, UINT64_C(1) << 4, UINT64_C(1) << 63,
                                             UINT64_MAX };
        static const uapi16_add_flags_t both = UAPI16_ADD_CROSS_MOUNTS | UAPI16_ADD_GRACEFUL;
        static const int no_descriptors[] = { -1, AT_FDCWD, INT_MIN };
        _cleanup_(closep) int tree = make_tree("misuse"), out = make_dir(tmp_fd, "misuse-out");
        _cleanup_(closep) int fd = scratch_file();
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *w = NULL, *none = NULL;
        _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *report = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *file = make_hello("a/file");
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        uint64_t record = 77;
        size_t size = 1;

        check_eq(uapi16_manifest_writer_open(o, fd, &w, &e), 0);
        check(w && !e);

        /* An object that is NULL, with a pointer for the error and without. */
        check_misuse(uapi16_manifest_writer_create_at(NULL, out, "m", &none, &e), &e, EINVAL);
        check_misuse(uapi16_manifest_writer_open(NULL, fd, &none, &e), &e, EINVAL);
        check_misuse(uapi16_manifest_writer_add_object(NULL, file, &e), &e, EINVAL);
        check_misuse(uapi16_manifest_writer_add_object(w, NULL, &e), &e, EINVAL);
        check_misuse(uapi16_manifest_writer_finish(NULL, &report, &e), &e, EINVAL);
        check_eq(uapi16_manifest_writer_create_at(NULL, out, "m", &none, NULL), -EINVAL);
        check_eq(uapi16_manifest_writer_open(NULL, fd, &none, NULL), -EINVAL);
        check_eq(uapi16_manifest_writer_add_object(NULL, file, NULL), -EINVAL);
        check_eq(uapi16_manifest_writer_add_object(w, NULL, NULL), -EINVAL);
        check_eq(uapi16_manifest_writer_finish(NULL, &report, NULL), -EINVAL);

        /* No pointer for the writer a call makes, and no name. */
        check_misuse(uapi16_manifest_writer_create_at(o, out, "m", NULL, &e), &e, EINVAL);
        check_misuse(uapi16_manifest_writer_open(o, fd, NULL, &e), &e, EINVAL);
        check_misuse(uapi16_manifest_writer_create_at(o, out, NULL, &none, &e), &e, EINVAL);

        /* Flags that this library doesn't have: every bit but the three of
         * the flags, also the one after them, which a later library can
         * have. The three can be given together. */
        for (size_t i = 0; i < ELEMENTSOF(no_flags); i++) {
                uint64_t no = no_flags[i];

                check_misuse(uapi16_manifest_writer_add_tree(w, tree, no, &e), &e, EOPNOTSUPP);
                check_eq(uapi16_manifest_writer_add_tree(w, tree, no, NULL), -EOPNOTSUPP);
        }

        /* A negative number is no descriptor, AT_FDCWD neither, and the
         * walk fails for that before it fails for a flag of a later
         * library. */
        for (size_t i = 0; i < ELEMENTSOF(no_descriptors); i++) {
                int no = no_descriptors[i];

                check_misuse(uapi16_manifest_writer_create_at(o, no, "m", &none, &e), &e, EBADF);
                check_misuse(uapi16_manifest_writer_open(o, no, &none, &e), &e, EBADF);
                check_misuse(uapi16_manifest_writer_add_tree(w, no, UAPI16_ADD_NONE, &e), &e, EBADF);
                check_misuse(uapi16_manifest_writer_add_tree(w, no, no_flags[0], &e), &e, EBADF);
        }
        check(!none && !report);

        /* None of that made a file or wrote anything, and none of it ended
         * the writer or walked a tree into it. Once it is finished, it takes
         * nothing more, and a finish again writes nothing and gives the same
         * report. */
        struct stat st;
        off_t finished_size;
        check_eq(fstatat(out, "m", &st, 0), -1);
        check_eq(size_of(fd), 0);
        check_eq(uapi16_manifest_writer_add_object(w, file, &e), 0);
        check_eq(uapi16_manifest_writer_finish(w, &report, &e), 0);
        check_eq(files_of(report), 1);
        check_eq(directories_of(report), 2);
        check(size_of(fd) > 0);
        finished_size = size_of(fd);
        report = uapi16_manifest_report_free(report);
        check_ended(uapi16_manifest_writer_add_object(w, file, &e), &e);
        check_eq(uapi16_manifest_writer_finish(w, &report, &e), 0);
        check_eq(files_of(report), 1);
        check_eq(directories_of(report), 2);
        report = uapi16_manifest_report_free(report);
        check_eq(uapi16_manifest_writer_add_object(w, file, NULL), -ESTALE);
        check_eq(uapi16_manifest_writer_finish(w, NULL, NULL), 0);
        check_eq(size_of(fd), finished_size);
        check(!report && !e);
        /* A call that is not valid fails for that still. */
        check_misuse(uapi16_manifest_writer_add_object(w, NULL, &e), &e, EINVAL);
        w = uapi16_manifest_writer_free(w);

        /* The two flags together, on a manifest that goes to a descriptor
         * and on one that goes to a new file. */
        empty(fd);
        check_eq(write_manifest(o, fd, tree, both, &report, &e), 0);
        report = uapi16_manifest_report_free(report);
        check_eq(create_manifest(o, out, "both", tree, both, &report, &e), 0);
        check(!e);

        /* No error says nothing. */
        check_eq(uapi16_error_kind(NULL), 0);
        check_eq(uapi16_error_errno(NULL), 0);
        check(!uapi16_error_path(NULL));
        check(!uapi16_error_hardlink_path(NULL));
        check_eq(uapi16_error_feature(NULL), UAPI16_FEATURE_NONE);
        check(!uapi16_error_raw_name(NULL, &size));
        check_eq(size, 0);
        check(!uapi16_error_raw_name(NULL, NULL));
        check_eq(uapi16_error_name_problem(NULL), 0);
        check(!uapi16_error_field(NULL));
        check_eq(uapi16_error_record_number(NULL, &record), -EINVAL);
        check_eq(record, 77);
        check_eq(uapi16_error_manifest_problem(NULL), 0);
        check(!uapi16_error_free(NULL));
        check(!uapi16_manifest_writer_free(NULL));
}

/*
 * What the walk of uapi16_manifest_writer_add_tree() records of a tree:
 * every file below its top in the order of the manifest, a symbolic link
 * with its target and without what it leads to, the names of one file as
 * such, and what the features ask for.
 */
static void test_walk(void) {
        static const char *const names[] = { "a", "a/file", "a/linked-too", "fifo", "link", "linked" };
        static const uapi16_add_flags_t both = UAPI16_ADD_CROSS_MOUNTS | UAPI16_ADD_GRACEFUL;
        static const struct timespec times[2] = {
                { .tv_sec = 1234567890, .tv_nsec = 123456789 },
                { .tv_sec = 1234567890, .tv_nsec = 123456789 },
        };
        _cleanup_(closep) int tree = make_tree("walk"), fd = scratch_file();
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *report = NULL;
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        _cleanup_(freep) char *plain = NULL, *flagged = NULL;
        const uapi16_file_object *root;
        features_t features;
        uapi16_inode_token_t linked = UAPI16_INODE_TOKEN_NONE;
        size_t plain_size, flagged_size;
        struct stat st;

        check_eq(write_manifest(o, fd, tree, UAPI16_ADD_NONE, &report, &e), 0);
        report = uapi16_manifest_report_free(report);
        reader = open_reader(fd);
        check_recorded(root_of(reader), FEATURES(DEFAULT_FEATURES));
        check_eq(order_of(root_of(reader)), UAPI16_ORDER_CODEPOINT);

        /* The top of the tree is the root, with what stat() says of it. */
        root = root_of(reader);
        check_eq(fstat(tree, &st), 0);
        check_str(name_of(root), "");
        check_eq(type_of(root), S_IFDIR);
        {
                uint32_t mode = 0, uid = 0, gid = 0;

                check_eq(uapi16_file_object_mode(root, &mode), 0);
                check_eq(mode, st.st_mode & 07777);
                check_eq(uapi16_file_object_uid(root, &uid), 0);
                check_eq(uid, st.st_uid);
                check_eq(uapi16_file_object_gid(root, &gid), 0);
                check_eq(gid, st.st_gid);
        }

        /* Every file below it follows, in the order of the manifest: a
         * directory right before what is in it. */
        for (size_t i = 0; i < ELEMENTSOF(names); i++) {
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *file = next_object(reader, names[i]);
                uapi16_sha256_digest_t hash;
                uapi16_inode_token_t token = 77;
                uint64_t size = 77;
                uint32_t mode = 0;
                const void *target;
                size_t target_size = 1;

                if (i > 0)
                        check_eq(uapi16_name_compare(names[i - 1], names[i]), UAPI16_NAME_BEFORE);
                check_eq(fstatat(tree, names[i], &st, AT_SYMLINK_NOFOLLOW), 0);
                check_eq(type_of(file), st.st_mode & S_IFMT);

                switch (st.st_mode & S_IFMT) {
                case S_IFREG:
                        /* A regular file has its size and the hash of its
                         * data, which is in the file of its name. */
                        check_eq(uapi16_file_object_size(file, &size), 0);
                        check_eq(size, 5);
                        check_eq(uapi16_file_object_sha256(file, &hash), 0);
                        check_hash(&hash, st.st_nlink > 1 ? SHA256_OF_TWICE : SHA256_OF_HELLO);
                        check_eq(source_kind_of(file), UAPI16_SOURCE_KIND_FILE);
                        check(!literal_of(file, NULL));
                        break;
                case S_IFLNK:
                        /* A symbolic link is recorded with its target, and
                         * is not followed: nothing is listed below it. It
                         * has no access mode. */
                        target = symlink_target_of(file, &target_size);
                        check(target);
                        check_same(target, target_size, "a", 1);
                        check_eq(source_kind_of(file), UAPI16_SOURCE_KIND_LITERAL);
                        check_eq(uapi16_file_object_size(file, &size), 0);
                        check_eq(size, 1);
                        check_eq(uapi16_file_object_mode(file, &mode), -ENODATA);
                        break;
                default:
                        /* A directory and a FIFO have no data. */
                        check_eq(uapi16_file_object_size(file, &size), -ENODATA);
                        check_eq(uapi16_file_object_sha256(file, &hash), -ENODATA);
                        check_eq(source_kind_of(file), NO_SOURCE);
                        break;
                }
                if (!S_ISLNK(st.st_mode)) {
                        check_eq(uapi16_file_object_mode(file, &mode), 0);
                        check_eq(mode, st.st_mode & 07777);
                }

                /* The two names of one file carry one token, and no other
                 * file has one. */
                if (!S_ISDIR(st.st_mode) && st.st_nlink > 1) {
                        check_eq(uapi16_file_object_inode_token(file, &token), 0);
                        check(token != UAPI16_INODE_TOKEN_NONE);
                        check(linked == UAPI16_INODE_TOKEN_NONE || linked == token);
                        linked = token;
                } else {
                        check_eq(uapi16_file_object_inode_token(file, &token), -ENODATA);
                        check_eq(token, 77);
                }
        }
        check_ends(reader);
        check(linked != UAPI16_INODE_TOKEN_NONE);
        reader = uapi16_reader_free(reader);

        /* The two flags change nothing for a tree without mount points and
         * without names a manifest can't hold. */
        plain = read_all(fd, &plain_size);
        flagged = manifest_of(o, tree, both, &flagged_size);
        check_same(flagged, flagged_size, plain, plain_size);

        /* A manifest that records nothing has the names and the types of
         * the files, and nothing else: no target of a symbolic link, and no
         * token. */
        check_eq(set_features(o, features_none()), 0);
        empty(fd);
        check_eq(write_manifest(o, fd, tree, UAPI16_ADD_NONE, &report, &e), 0);
        check_eq(bytes_of(report), 15);
        report = uapi16_manifest_report_free(report);
        reader = open_reader(fd);
        check_recorded(root_of(reader), features_none());
        check_stated(root_of(reader), features_none());
        for (size_t i = 0; i < ELEMENTSOF(names); i++) {
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *file = next_object(reader, names[i]);

                check_eq(fstatat(tree, names[i], &st, AT_SYMLINK_NOFOLLOW), 0);
                check_eq(type_of(file), st.st_mode & S_IFMT);
                check_stated(file, features_none());
                check(!literal_of(file, NULL));
        }
        check_ends(reader);
        reader = uapi16_reader_free(reader);

        /* The modification time, as stat() has it, and the name of the
         * owner as the user database has it, or none where it does not have
         * one, which the report counts. */
        features = FEATURES(DEFAULT_FEATURES, UAPI16_FEATURE_MTIME, UAPI16_FEATURE_USER_NAME);
        check_eq(utimensat(tree, "a/file", times, 0), 0);
        check_eq(fstatat(tree, "a/file", &st, 0), 0);
        check_eq(st.st_mtim.tv_sec, times[1].tv_sec);
        check_eq(set_features(o, features), 0);
        empty(fd);
        check_eq(write_manifest(o, fd, tree, UAPI16_ADD_NONE, &report, &e), 0);
        reader = open_reader(fd);
        check_recorded(root_of(reader), features);
        {
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *a = next_object(reader, "a");
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *file = next_object(reader, "a/file");
                const struct passwd *owner = getpwuid(getuid());
                uint64_t mtime = 0;

                check_eq(uapi16_file_object_mtime_nsec(file, &mtime), 0);
                check_eq(mtime, (uint64_t) st.st_mtim.tv_sec * UINT64_C(1000000000) +
                                        (uint64_t) st.st_mtim.tv_nsec);
                if (owner) {
                        check_str(user_name_of(file), owner->pw_name);
                        check_eq(fields_omitted_of(report), 0);
                } else {
                        check(!user_name_of(file));
                        check(fields_omitted_of(report) > 0);
                }
                check(!group_name_of(file));
        }
        check(!e);
}

/*
 * The extended attributes of the user namespace, which the walk records
 * where the manifest has the feature: the names without "user." in front,
 * in their order, and the values as the bytes they are. A file without any
 * lists none. Where the file system of the temporary directory has no such
 * attributes, there is nothing to test.
 */
static void test_walk_xattrs(void) {
        static const char binary[] = { 'b', 0, (char) 0xff };
        _cleanup_(closep) int tree = make_dir(tmp_fd, "xattrs"), fd = scratch_file(), file = -1;
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *with = NULL, *without = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        const char *name = NULL;
        const void *value = NULL;
        size_t count = 77, size = 77;
        int r;

        make_file(tree, "with", "");
        make_file(tree, "without", "");
        file = openat(tree, "with", O_RDONLY | O_CLOEXEC);
        check(file >= 0);
        if (fsetxattr(file, "user.text", "a value", 7, 0) < 0) {
                fprintf(stderr, "skipping the extended attributes of a tree: %s\n", strerror(errno));
                return;
        }
        check_eq(fsetxattr(file, "user.binary", binary, sizeof(binary), 0), 0);
        check_eq(fsetxattr(file, "user.empty", "", 0, 0), 0);

        r = set_features(o, FEATURES(DEFAULT_FEATURES, UAPI16_FEATURE_USER_XATTR));
        check_eq(r, 0);
        check_eq(write_manifest(o, fd, tree, UAPI16_ADD_NONE, NULL, &e), 0);
        reader = open_reader(fd);
        check_eq(uapi16_file_object_user_xattrs(root_of(reader), &count), 0);
        check_eq(count, 0);

        with = next_object(reader, "with");
        check_eq(uapi16_file_object_user_xattrs(with, &count), 0);
        check_eq(count, 3);
        check_eq(user_xattr_of(with, 0, &name, &value, &size), 0);
        check_str(name, "binary");
        check_same(value, size, binary, sizeof(binary));
        check_eq(user_xattr_of(with, 1, &name, &value, &size), 0);
        check_str(name, "empty");
        check_eq(size, 0);
        check_eq(user_xattr_of(with, 2, &name, &value, &size), 0);
        check_str(name, "text");
        check_same(value, size, "a value", 7);
        check(states(with, UAPI16_FEATURE_USER_XATTR));

        /* The file without any lists none, which the manifest says by its
         * feature: the object has no field for it. */
        without = next_object(reader, "without");
        count = 77;
        check_eq(uapi16_file_object_user_xattrs(without, &count), 0);
        check_eq(count, 0);
        check(!states(without, UAPI16_FEATURE_USER_XATTR));
        check_ends(reader);
        check(!e);
}

/*
 * A call whose `reterr` points to something is refused before it does
 * anything, by every function that takes a `reterr`, and what is there
 * stays there: an error that was not freed, and what is no error at all,
 * which nothing reads through.
 */
static void test_error_pointers(void) {
        static max_align_t no_error;
        _cleanup_(closep) int tree = make_tree("pointers"), out = make_dir(tmp_fd, "pointers-out");
        _cleanup_(closep) int fd = scratch_file(), written = scratch_file();
        _cleanup_(closep) int manifest =
                manifest_file(ROOT FILE_OBJECT("a") SIGNATURE_OBJECT("openpgp") TRAILER);
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *w = NULL, *none = NULL;
        _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *report = NULL;
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL, *no_reader = NULL, *fed = NULL;
        _cleanup_(uapi16_writer_freep) uapi16_writer *records = NULL, *no_records = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *file = make_hello("file");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *labelled = make_object("labelled");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *first = NULL, *no_object = NULL;
        _cleanup_(uapi16_contents_object_freep) uapi16_contents_object *contents = make_contents(NULL);
        _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *signature = NULL, *no_signature = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *held = NULL;
        uapi16_error *holds[2], *e;
        size_t before, begun, taken = 77;

        check_eq(uapi16_manifest_writer_open(o, fd, &w, NULL), 0);
        reader = open_reader(manifest);
        check_eq(uapi16_reader_new(&fed), 0);
        records = begin_records(NULL, written);
        begun = size_of(written);
        check_eq(uapi16_signature_object_new("openpgp", &signature), 0);

        /* The error that is held: that of a file object that a writer
         * refuses for the label of a file system, which only the root has. */
        check_eq(uapi16_file_object_set_fs_label(labelled, "label"), 0);
        check_eq(uapi16_manifest_writer_add_object(w, labelled, &held), -EBADMSG);
        check(held);
        holds[0] = held;
        holds[1] = (uapi16_error *) &no_error;
        before = open_descriptors();

        for (size_t i = 0; i < ELEMENTSOF(holds); i++) {
                e = holds[i];
                check_eq(uapi16_manifest_writer_create_at(o, out, "m", &none, &e), -EINVAL);
                check_eq(uapi16_manifest_writer_open(o, fd, &none, &e), -EINVAL);
                check_eq(uapi16_manifest_writer_add_object(w, file, &e), -EINVAL);
                check_eq(uapi16_manifest_writer_add_tree(w, tree, UAPI16_ADD_NONE, &e), -EINVAL);
                check_eq(uapi16_manifest_writer_finish(w, &report, &e), -EINVAL);
                check_eq(uapi16_reader_open(manifest, &no_reader, &e), -EINVAL);
                check_eq(uapi16_reader_next(reader, &no_object, &e), -EINVAL);
                check_eq(uapi16_reader_next_signature(reader, &no_signature, &e), -EINVAL);
                check_eq(uapi16_reader_feed(fed, RS, 1, &taken, &e), -EINVAL);
                check_eq(new_and_begin(fd, NULL, NULL, NULL, &no_records, &e), -EINVAL);
                check_eq(uapi16_writer_write_file(records, file, &e), -EINVAL);
                check_eq(uapi16_writer_write_signature(records, signature, &e), -EINVAL);
                check_eq(uapi16_writer_finish(records, &e), -EINVAL);
                check_eq(uapi16_file_object_new("new", &no_object, &e), -EINVAL);
                check_eq(uapi16_file_object_set_name(file, "renamed", &e), -EINVAL);
                check_eq(uapi16_contents_object_set_file(contents, "elsewhere", &e), -EINVAL);
                check_eq(uapi16_file_object_check_validity(file, 0, &e), -EINVAL);
                /* It is refused for that before anything else is looked
                 * at: a negative descriptor fails with EBADF otherwise, and
                 * a name that is none with the rule it breaks. */
                check_eq(uapi16_manifest_writer_open(o, -1, &none, &e), -EINVAL);
                check_eq(uapi16_reader_open(-1, &no_reader, &e), -EINVAL);
                check_eq(new_and_begin(-1, NULL, NULL, NULL, &no_records, &e), -EINVAL);
                check_eq(uapi16_file_object_new("a//b", &no_object, &e), -EINVAL);
                check(e == holds[i]);
                check(!none && !report && !no_reader && !no_records && !no_object && !no_signature);
                check_eq(taken, 77);
        }

        /* The error is the one it was. */
        check_eq(uapi16_error_kind(held), UAPI16_ERROR_MANIFEST);
        check_eq(uapi16_error_errno(held), EBADMSG);
        check_str(uapi16_error_path(held), "labelled");
        check_str(uapi16_error_field(held), "fsLabel");
        check_str(problem_name(held), "fieldNotPermitted");

        /* No call made a file, wrote anything or kept a descriptor. */
        check_eq(count_entries(tmp_fd, "pointers-out"), 0);
        check_eq(size_of(fd), 0);
        check_eq(size_of(written), begun);
        check_eq(open_descriptors(), before);

        /* None changed its object: the file object has its name, and the
         * contents object names no file. */
        check_str(name_of(file), "file");
        check(!file_of(contents));

        /* None read anything: the reader hands out its first file object,
         * says that signature objects follow, and hands out the first of
         * them. */
        first = next_object(reader, "a");
        check_eq(uapi16_reader_next(reader, &no_object, NULL), UAPI16_READ_SIGNATURES_BEGIN);
        check_eq(uapi16_reader_next_signature(reader, &no_signature, NULL), UAPI16_READ_SIGNATURE);
        check_str(mechanism_of(no_signature), "openpgp");

        /* None added anything to the writer or finished it, and none wrote
         * a record or finished the writer of records. */
        check_listed(w, 0, 1, 0);
        check_eq(uapi16_writer_write_file(records, file, NULL), 0);
        check_eq(uapi16_writer_finish(records, NULL), 0);

        /* `reterr` is looked at before the object: one that is finished
         * fails for it as well. */
        e = held;
        check_eq(uapi16_manifest_writer_add_object(w, file, NULL), -ESTALE);
        check_eq(uapi16_manifest_writer_add_object(w, file, &e), -EINVAL);
        check_eq(uapi16_manifest_writer_finish(w, &report, &e), -EINVAL);
        check_eq(uapi16_writer_write_file(records, file, NULL), -ESTALE);
        check_eq(uapi16_writer_write_file(records, file, &e), -EINVAL);
        check_eq(uapi16_writer_finish(records, &e), -EINVAL);
        check(e == held && !report);
}

/*
 * A reader of memory borrows the bytes, which the caller keeps until it
 * freed the reader, and reads the manifest as a reader of a descriptor
 * does. What the reader hands out owns what it has, and stays once the
 * reader and the bytes are gone, which ASan would find otherwise. No bytes
 * are no manifest.
 */
static void test_memory(void) {
        static const char text[] =
                "\x1e{\"mediaType\":\"application/vnd.uapi.16.manifest\"}\n"
                "\x1e{\"name\":\"a\",\"type\":\"dir\"}\n"
                "\x1e{\"name\":\"a/b\",\"size\":0}\n"
                "\x1e{\"mediaType\":\"application/vnd.uapi.16.trailer\"}\n";
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *o = NULL, *a = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        char *lent = strdup(text);

        check(lent);
        check_eq(uapi16_reader_open_memory(lent, strlen(lent), &reader, &e), 0);
        read_root(reader);
        check_str(name_of(root_of(reader)), "");
        a = next_object(reader, "a");
        o = next_object(reader, "a/b");
        check_ends(reader);
        reader = uapi16_reader_free(reader);
        memset(lent, 0, strlen(text));
        free(lent);
        check_str(name_of(a), "a");
        check_str(name_of(o), "a/b");

        /* No bytes are no manifest, which the first read finds, and NULL
         * with a size is no bytes. */
        check_eq(uapi16_reader_open_memory(NULL, 0, &reader, &e), 0);
        check_eq(read_first(reader, &e), -EBADMSG);
        check_eq(uapi16_error_kind(e), UAPI16_ERROR_MANIFEST);
        e = uapi16_error_free(e);
        reader = uapi16_reader_free(reader);
        check_misuse(uapi16_reader_open_memory(NULL, 1, &reader, &e), &e, EINVAL);
        check_misuse(uapi16_reader_open_memory(text, strlen(text), NULL, &e), &e, EINVAL);
        check(!reader);
}

/*
 * An error says what the error of Rust says, and one that only the C API
 * makes says what is wrong with the call. A field the C API refuses on an
 * object is refused as a reader refuses it, and named as a writer names
 * what it refuses. The message belongs to the error.
 */
static void test_error_messages(void) {
        static const char revoked[] =
                "\x1e{\"mediaType\":\"application/vnd.uapi.16.manifest\",\"validity\":\"revoked\"}\n"
                "\x1e{\"mediaType\":\"application/vnd.uapi.16.trailer\"}\n";
        _cleanup_(closep) int fd = manifest_file(revoked), out = scratch_file();
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = open_reader(fd), *none = NULL;
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_writer_freep) uapi16_writer *w = NULL;
        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *listing = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *root = make_object(""), *x = make_object("x");
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        const char *message = NULL;
        uint64_t record;

        check_eq(uapi16_file_object_check_validity(root_of(reader), 0, &e), -EKEYREVOKED);
        message = uapi16_error_message(e);
        check_str(message, "the manifest is revoked");
        check(uapi16_error_message(e) == message);
        check(!uapi16_error_message(NULL));
        e = uapi16_error_free(e);

        /* Those of calls that are not valid, which only C has, say what is
         * wrong with them. */
        check_eq(uapi16_reader_open(-1, &none, &e), -EBADF);
        check_str(uapi16_error_message(e), "a descriptor is negative, which is no descriptor");
        check(!none);
        e = uapi16_error_free(e);
        check_eq(uapi16_reader_open(fd, NULL, &e), -EINVAL);
        check(strstr(uapi16_error_message(e), "NULL"));
        e = uapi16_error_free(e);

        /* A field that only the root has, on another object, in the record
         * it would have been and in none yet. */
        check_eq(uapi16_file_object_set_fs_label(x, "label"), 0);
        check_eq(new_and_begin(out, root, NULL, NULL, &w, &e), 0);
        check_eq(uapi16_writer_write_file(w, x, &e), -EBADMSG);
        check_str(uapi16_error_message(e),
                  "manifest record 1 (x): 'fsLabel' is only permitted on the root file object");
        check_eq(uapi16_error_record_number(e, &record), 0);
        check_eq(record, 1);
        check_str(uapi16_error_path(e), "x");
        check_str(uapi16_error_field(e), "fsLabel");
        e = uapi16_error_free(e);
        check_eq(uapi16_manifest_writer_open(o, out, &listing, &e), 0);
        check_eq(uapi16_manifest_writer_add_object(listing, x, &e), -EBADMSG);
        check_str(uapi16_error_message(e), "file object (x): 'fsLabel' is only permitted on the root file object");
        check_eq(uapi16_error_record_number(e, &record), -ENODATA);
        e = uapi16_error_free(e);
        /* A field that only another object has, on the root, in the
         * record of the root and in none yet. */
        w = uapi16_writer_free(w);
        check_eq(uapi16_file_object_set_size(root, 5), 0);
        check_eq(new_and_begin(out, root, NULL, NULL, &w, &e), -EBADMSG);
        check_str(uapi16_error_message(e), "manifest record 0: 'size' is not permitted on the root file object");
        check_eq(uapi16_error_record_number(e, &record), 0);
        check_eq(record, 0);
        check_str(uapi16_error_path(e), "");
        e = uapi16_error_free(e);
        check_eq(uapi16_manifest_writer_add_object(listing, root, &e), -EBADMSG);
        check_str(uapi16_error_message(e), "root file object: 'size' is not permitted on the root file object");
        check_eq(uapi16_error_record_number(e, &record), -ENODATA);
        check_str(uapi16_error_path(e), "");
}

static void test_names(void) {
        char too_long[UAPI16_NAME_MAX + 2];
        const struct {
                const char *name;
                uapi16_name_problem_t problem;
        } no_names[] = {
                { "\xff", UAPI16_NAME_PROBLEM_NOT_UTF8 },
                { "a/\xc3", UAPI16_NAME_PROBLEM_NOT_UTF8 },
                { too_long, UAPI16_NAME_PROBLEM_TOO_LONG },
                { UAPI16_FILE_NAME, UAPI16_NAME_PROBLEM_RESERVED },
                { UAPI16_FILE_NAME ".sig/x", UAPI16_NAME_PROBLEM_RESERVED },
                { "a\001b", UAPI16_NAME_PROBLEM_CONTROL_CHARACTER },
                { "a/b\177", UAPI16_NAME_PROBLEM_CONTROL_CHARACTER },
                { "a/\xef\xbf\xbe", UAPI16_NAME_PROBLEM_NONCHARACTER },
                { "a//b", UAPI16_NAME_PROBLEM_EMPTY_COMPONENT },
                { "/a", UAPI16_NAME_PROBLEM_EMPTY_COMPONENT },
                { "a/", UAPI16_NAME_PROBLEM_EMPTY_COMPONENT },
                { ".", UAPI16_NAME_PROBLEM_DOT_COMPONENT },
                { "a/../b", UAPI16_NAME_PROBLEM_DOT_COMPONENT },
        };
        static const char *const no_file_names[] = {
                "",     "x/",      ".",        "..", "sub/.", "sub/..", "/",       "/m",       "./m",
                "../m", "sub/./m", "sub/../m", "//", "/./",   "/../",   "sub//..", "../sub/m", "sub/../../m",
        };
        static const struct {
                const char *name;
                int error;
        } not_below[] = {
                { "inside/m", ELOOP },
                { "outside/m", ELOOP },
                { "sub/outside/m", ELOOP },
                { "inside/missing/m", ELOOP },
                { "file/m", ENOTDIR },
                { "sub/file/m", ENOTDIR },
                { "missing/m", ENOENT },
                { "sub/missing/m", ENOENT },
        };
        _cleanup_(closep) int tree = make_tree("names"), out = make_dir(tmp_fd, "names-out");
        _cleanup_(closep) int fd = scratch_file(), sub = make_dir(out, "sub");
        _cleanup_(closep) int elsewhere = make_dir(tmp_fd, "names-elsewhere"), probe = -1;
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *w = NULL, *none = NULL;
        _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *report = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *named = make_object("named");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *longest = NULL, *accented = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *no_object = NULL;
        _cleanup_(uapi16_contents_object_freep) uapi16_contents_object *contents = make_contents("blob");
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        _cleanup_(freep) char *written = NULL;
        size_t written_size;
        struct stat st;
        int r;

        memset(too_long, 'a', sizeof(too_long) - 1);
        too_long[sizeof(too_long) - 1] = 0;

        /* A name that is none is refused for the rule it breaks: as the
         * name of a new file object, as another name for one, and, but for
         * the reservation of the manifest, as the name of the file its data
         * is in. The object stays as it was. */
        for (size_t i = 0; i < ELEMENTSOF(no_names); i++) {
                const char *no = no_names[i].name;
                bool no_path = no_names[i].problem != UAPI16_NAME_PROBLEM_RESERVED;

                check_eq(uapi16_file_object_new(no, &no_object, NULL), -EINVAL);
                check_eq(uapi16_file_object_set_name(named, no, NULL), -EINVAL);
                if (no_path)
                        check_eq(uapi16_contents_object_set_file(contents, no, NULL), -EINVAL);

                r = uapi16_file_object_new(no, &no_object, &e);
                check_error(r, e, UAPI16_ERROR_INVALID_ARGUMENT, EINVAL, NULL, CHECK_NAME);
                check_eq(uapi16_error_name_problem(e), no_names[i].problem);
                check(!uapi16_error_raw_name(e, NULL));
                e = uapi16_error_free(e);

                r = uapi16_file_object_set_name(named, no, &e);
                check_error(r, e, UAPI16_ERROR_INVALID_ARGUMENT, EINVAL, NULL, CHECK_NAME);
                check_eq(uapi16_error_name_problem(e), no_names[i].problem);
                e = uapi16_error_free(e);

                if (no_path) {
                        r = uapi16_contents_object_set_file(contents, no, &e);
                        check_error(r, e, UAPI16_ERROR_INVALID_ARGUMENT, EINVAL, NULL, CHECK_NAME);
                        check_eq(uapi16_error_name_problem(e), no_names[i].problem);
                        e = uapi16_error_free(e);
                }

                check(!no_object);
                check_str(name_of(named), "named");
                check_str(file_of(contents), "blob");
        }

        /* A file that belongs to the manifest can hold the data of a file
         * object, although no file object can have its name. */
        for (size_t i = 0; i < ELEMENTSOF(no_names); i++) {
                if (no_names[i].problem != UAPI16_NAME_PROBLEM_RESERVED)
                        continue;
                check_eq(uapi16_contents_object_set_file(contents, no_names[i].name, &e), 0);
                check_str(file_of(contents), no_names[i].name);
        }
        check_eq(uapi16_contents_object_set_file(contents, "blob", &e), 0);
        check(!e);

        /* The empty name is the name of the root. No file has its data in
         * a file of that name, which is refused as a name that is empty. */
        r = uapi16_contents_object_set_file(contents, "", &e);
        check_error(r, e, UAPI16_ERROR_INVALID_ARGUMENT, EINVAL, NULL, CHECK_NAME);
        check_eq(uapi16_error_name_problem(e), UAPI16_NAME_PROBLEM_EMPTY);
        e = uapi16_error_free(e);
        check_str(file_of(contents), "blob");

        /* The longest name is one, and so is one that is not ASCII. A
         * manifest lists them as they are. */
        too_long[UAPI16_NAME_MAX] = 0;
        check_eq(uapi16_file_object_new(too_long, &longest, &e), 0);
        check_str(name_of(longest), too_long);
        check_eq(uapi16_file_object_new("b/\xc3\xa9", &accented, &e), 0);
        check_str(name_of(accented), "b/\xc3\xa9");
        check_eq(set_contents_file(accented, too_long, &e), 0);
        check_eq(uapi16_manifest_writer_open(o, fd, &w, &e), 0);
        check_eq(uapi16_manifest_writer_add_object(w, longest, &e), 0);
        check_eq(uapi16_manifest_writer_add_object(w, accented, &e), 0);
        check_eq(uapi16_manifest_writer_finish(w, &report, &e), 0);
        check_eq(files_of(report), 2);
        check_eq(directories_of(report), 2);
        report = uapi16_manifest_report_free(report);
        w = uapi16_manifest_writer_free(w);
        written = read_all(fd, &written_size);
        check_manifest(written, written_size);
        check(strstr(written, "\"name\":\"b/\xc3\xa9\""));
        check(strstr(written, too_long));

        /* The name of a new file is a path below its directory. One that
         * names no file there is refused before anything is looked up:
         * one that is empty or that ends in a slash, "." or "..", an
         * absolute one, and one with "." or ".." on the way. */
        for (size_t i = 0; i < ELEMENTSOF(no_file_names); i++) {
                const char *no = no_file_names[i];

                check_misuse(uapi16_manifest_writer_create_at(o, out, no, &none, &e), &e, EINVAL);
        }

        /* The directories on the way are opened one at a time, and none
         * through a symbolic link, whether it leads out of the directory
         * or not: a link fails with ELOOP, a file with ENOTDIR, and a name
         * that is not there with ENOENT. Nothing is made anywhere. */
        check_eq(symlinkat("sub", out, "inside"), 0);
        check_eq(symlinkat("../names-elsewhere", out, "outside"), 0);
        check_eq(symlinkat("../../names-elsewhere", sub, "outside"), 0);
        make_file(out, "file", "");
        make_file(sub, "file", "");
        for (size_t i = 0; i < ELEMENTSOF(not_below); i++) {
                r = uapi16_manifest_writer_create_at(o, out, not_below[i].name, &none, &e);
                check_error(r, e, UAPI16_ERROR_IO, not_below[i].error, NULL, 0);
                e = uapi16_error_free(e);
        }
        check(!none && !report);
        check_eq(count_entries(tmp_fd, "names-elsewhere"), 0);
        check_eq(count_entries(out, "sub"), 2);
        check_eq(count_entries(tmp_fd, "names-out"), 4);

        /* A name with directories on the way names a file in the last of
         * them. */
        check_eq(create_manifest(o, out, "sub/m", tree, UAPI16_ADD_NONE, &report, &e), 0);
        check_eq(fstatat(sub, "m", &st, 0), 0);
        check(st.st_size > 0);
        report = uapi16_manifest_report_free(report);

        /* The name is taken as the bytes it is, which need not be UTF-8,
         * where the file system takes such a name. */
        probe = openat(out, "\xfe", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
        if (probe < 0) {
                fprintf(stderr, "skipping the names of new files that are not UTF-8: %s\n", strerror(errno));
                return;
        }
        check_eq(uapi16_manifest_writer_create_at(o, out, "\xff", &w, &e), 0);
        check_eq(uapi16_manifest_writer_add_object(w, named, &e), 0);
        check_eq(uapi16_manifest_writer_finish(w, NULL, &e), 0);
        check_eq(fstatat(out, "\xff", &st, AT_SYMLINK_NOFOLLOW), 0);
        check(S_ISREG(st.st_mode) && st.st_size > 0);
        check_eq(create_manifest(o, out, "sub/caf\xe9", tree, UAPI16_ADD_NONE, &report, &e), 0);
        check_eq(fstatat(sub, "caf\xe9", &st, AT_SYMLINK_NOFOLLOW), 0);
        check(S_ISREG(st.st_mode) && st.st_size > 0);
        check(!e);
}

/* A file with a name that a manifest can't hold, which fails the walk of
 * its tree with `error` for the rule `problem`, unless it is left out. The
 * error is about the directory `in` that the file is in. */
static void check_unwritable(int tree, const char *in, const char *raw, int error,
                             uapi16_name_problem_t problem) {
        _cleanup_(closep) int fd = scratch_file(), out = dup(tmp_fd);
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *report = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        const void *name;
        size_t size = 0;
        struct stat st;
        int r;

        r = write_manifest(o, fd, tree, UAPI16_ADD_NONE, &report, &e);
        check_error(r, e, UAPI16_ERROR_UNWRITABLE_NAME, error, in, CHECK_NAME);
        check_eq(uapi16_error_name_problem(e), problem);
        name = uapi16_error_raw_name(e, &size);
        check(name);
        check_eq(size, strlen(raw));
        check_eq(memcmp(name, raw, size), 0);
        check(uapi16_error_raw_name(e, NULL) == name);
        e = uapi16_error_free(e);
        check_eq(write_manifest(o, fd, tree, UAPI16_ADD_NONE, &report, NULL), -error);
        check_eq(write_manifest(o, fd, tree, UAPI16_ADD_CROSS_MOUNTS, &report, NULL), -error);

        /* A new file fails the same way, and is not made. */
        check(out >= 0);
        r = create_manifest(o, out, "unwritable.manifest", tree, UAPI16_ADD_NONE, &report, &e);
        check_error(r, e, UAPI16_ERROR_UNWRITABLE_NAME, error, in, CHECK_NAME);
        check_eq(fstatat(out, "unwritable.manifest", &st, AT_SYMLINK_NOFOLLOW), -1);
        check_eq(errno, ENOENT);

        /* Nothing was written, and no report made. */
        check(!report);
        check_eq(size_of(fd), 0);

        r = write_manifest(o, fd, tree, UAPI16_ADD_GRACEFUL, &report, NULL);
        check_eq(r, 0);
        check_eq(entries_omitted_of(report), 1);
        check(size_of(fd) > 0);
}

/*
 * What a walk may not read: a directory that may not be opened, one that
 * may be searched but not listed, and a regular file that may not be
 * opened. Without UAPI16_ADD_GRACEFUL each fails the walk with EACCES. With
 * it a directory is left out with everything in it, as one entry, and the
 * file is listed without the hash of its data, as one field, unless the
 * manifest records what is read through the open file: its extended
 * attributes or an inode flag. Then it is left out, as its object would
 * say that it has none, or that the flag is cleared. A feature the
 * temporary directory has not skips its case. Nothing stops root.
 */
static void test_graceful_permissions(void) {
        static const struct {
                bool directory;
                mode_t mode;
                uapi16_feature_t feature;
                bool kept;
                uint64_t entries, fields;
        } cases[] = {
                { true, 0000, UAPI16_FEATURE_NONE, false, 1, 0 },
                { true, 0311, UAPI16_FEATURE_NONE, false, 1, 0 },
                { false, 0000, UAPI16_FEATURE_NONE, true, 0, 1 },
                { false, 0000, UAPI16_FEATURE_USER_XATTR, false, 1, 0 },
                { false, 0000, UAPI16_FEATURE_FLAG_IMMUTABLE, false, 1, 0 },
        };

        if (geteuid() == 0) {
                fprintf(stderr, "skipping files a walk may not read: nothing stops root\n");
                return;
        }
        for (size_t i = 0; i < ELEMENTSOF(cases); i++) {
                _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
                _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *report = NULL;
                _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *denied = NULL, *plain = NULL;
                _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
                _cleanup_(closep) int tree = -1, fd = scratch_file();
                uapi16_sha256_digest_t hash;
                char name[32];
                int r;

                snprintf(name, sizeof(name), "graceful-%zu", i);
                tree = make_dir(tmp_fd, name);
                make_file(tree, "plain", "data");
                if (cases[i].directory) {
                        _cleanup_(closep) int dir = make_dir(tree, "denied");

                        make_file(dir, "file", "");
                } else
                        make_file(tree, "denied", "data");
                if (cases[i].feature != UAPI16_FEATURE_NONE)
                        check_eq(set_features(o, FEATURES(DEFAULT_FEATURES, cases[i].feature)), 0);
                check_eq(fchmodat(tree, "denied", cases[i].mode, 0), 0);
                r = write_manifest(o, fd, tree, UAPI16_ADD_NONE, NULL, &e);
                if (r == -EOPNOTSUPP) {
                        fprintf(stderr, "skipping a file a walk may not read: %s\n", uapi16_error_message(e));
                        check_eq(fchmodat(tree, "denied", 0755, 0), 0);
                        continue;
                }
                check_error(r, e, UAPI16_ERROR_IO, EACCES, "denied", 0);
                e = uapi16_error_free(e);
                check_eq(size_of(fd), 0);
                check_eq(write_manifest(o, fd, tree, UAPI16_ADD_GRACEFUL, &report, &e), 0);
                check_eq(fchmodat(tree, "denied", 0755, 0), 0);
                check_eq(entries_omitted_of(report), cases[i].entries);
                check_eq(fields_omitted_of(report), cases[i].fields);
                check_eq(files_of(report), cases[i].kept ? 2 : 1);
                reader = open_reader(fd);
                if (cases[i].kept) {
                        denied = next_object(reader, "denied");
                        check_eq(uapi16_file_object_sha256(denied, &hash), -ENODATA);
                }
                plain = next_object(reader, "plain");
                check_eq(uapi16_file_object_sha256(plain, &hash), 0);
                check_ends(reader);
                check(!e);
        }
}

/*
 * A file with an extended attribute whose name a manifest can't hold fails
 * a walk that records extended attributes, as a manifest lists all of them
 * or none, and UAPI16_ADD_GRACEFUL leaves it out, as one entry. It is
 * skipped where the temporary directory takes no such name.
 */
static void test_graceful_xattr_names(void) {
        _cleanup_(closep) int tree = make_dir(tmp_fd, "graceful-xattr-names"), fd = scratch_file();
        _cleanup_(closep) int odd = -1;
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *report = NULL;
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *plain = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        int r;

        make_file(tree, "plain", "");
        make_file(tree, "odd", "");
        odd = openat(tree, "odd", O_RDONLY | O_CLOEXEC);
        check(odd >= 0);
        if (fsetxattr(odd, "user.\xff", "", 0, 0) < 0) {
                fprintf(stderr, "skipping an attribute name a manifest can't hold: %m\n");
                return;
        }
        check_eq(set_features(o, FEATURES(DEFAULT_FEATURES, UAPI16_FEATURE_USER_XATTR)), 0);
        r = write_manifest(o, fd, tree, UAPI16_ADD_NONE, NULL, &e);
        check_error(r, e, UAPI16_ERROR_FEATURE_UNAVAILABLE, EOPNOTSUPP, "odd", CHECK_FEATURE);
        check_eq(uapi16_error_feature(e), UAPI16_FEATURE_USER_XATTR);
        e = uapi16_error_free(e);
        check_eq(write_manifest(o, fd, tree, UAPI16_ADD_GRACEFUL, &report, &e), 0);
        check_eq(entries_omitted_of(report), 1);
        check_eq(fields_omitted_of(report), 0);
        check_eq(files_of(report), 1);
        reader = open_reader(fd);
        plain = next_object(reader, "plain");
        check_ends(reader);
        check(!e);
}

static void test_unwritable_names(void) {
        char component[COMPONENT_MAX + 1], deep[UAPI16_NAME_MAX + 1];
        _cleanup_(closep) int control = make_dir(tmp_fd, "unwritable-control");
        _cleanup_(closep) int not_utf8 = make_dir(tmp_fd, "unwritable-utf8");
        _cleanup_(closep) int too_long = make_dir(tmp_fd, "unwritable-long");
        _cleanup_(closep) int whole = make_dir(tmp_fd, "unwritable-directory");
        _cleanup_(closep) int sub = make_dir(control, "sub"), other = make_dir(not_utf8, "sub");
        _cleanup_(closep) int below = make_dir(whole, "new\nline");
        int dir = dup(too_long);
        size_t length = 0;

        make_file(sub, "tab\there", "");
        check_unwritable(control, "sub", "tab\there", EINVAL, UAPI16_NAME_PROBLEM_CONTROL_CHARACTER);

        make_file(not_utf8, "caf\xe9", "");
        make_file(other, "fine", "");
        check_unwritable(not_utf8, "", "caf\xe9", EILSEQ, UAPI16_NAME_PROBLEM_NOT_UTF8);

        /* A directory with such a name is left out with everything below
         * it, as one. */
        make_file(below, "one", "");
        make_file(below, "two", "");
        check_unwritable(whole, "", "new\nline", EINVAL, UAPI16_NAME_PROBLEM_CONTROL_CHARACTER);

        /* Sixteen directories inside each other whose names are as long as
         * a name gets make the longest name of a file object. A file in
         * the last of them has a longer one. */
        memset(component, 'd', COMPONENT_MAX);
        component[COMPONENT_MAX] = 0;
        check(dir >= 0);
        while (length + COMPONENT_MAX <= UAPI16_NAME_MAX) {
                int next = make_dir(dir, component);

                close(dir);
                dir = next;
                if (length > 0)
                        deep[length++] = '/';
                memcpy(deep + length, component, COMPONENT_MAX);
                length += COMPONENT_MAX;
        }
        deep[length] = 0;
        check_eq(length, UAPI16_NAME_MAX);
        make_file(dir, "x", "");
        close(dir);
        check_unwritable(too_long, deep, "x", ENAMETOOLONG, UAPI16_NAME_PROBLEM_TOO_LONG);
}

/* What says when a file is read, and changes it then, once. */
static volatile sig_atomic_t grown;
static int grow_fd = -1;

static void grow(int signal) {
        (void) signal;
        if (!grown && write(grow_fd, "!", 1) == 1)
                grown = 1;
}

/*
 * UAPI16_ERROR_CHANGED: a file that changes while the walk reads it. The
 * kernel says when that is: a watch of the file sends a signal for a read
 * of it to the thread that reads, which gets it before its read returns.
 * The handler appends to the file. Where there is no such watch, there is
 * nothing to test.
 */
static void test_changes(void) {
        _cleanup_(closep) int tree = make_dir(tmp_fd, "changes"), fd = scratch_file();
        _cleanup_(closep) int watch = -1;
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *report = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        struct f_owner_ex owner = { .type = F_OWNER_TID, .pid = (pid_t) syscall(SYS_gettid) };
        struct sigaction append = { .sa_handler = grow }, old;
        char path[PATH_MAX];
        int r;

        make_file(tree, "before", "data");
        make_file(tree, "file", "hello");
        check((size_t) snprintf(path, sizeof(path), "%s/changes/file", tmp_path) < sizeof(path));
        watch = inotify_init1(IN_CLOEXEC | IN_NONBLOCK);
        if (watch < 0 || inotify_add_watch(watch, path, IN_ACCESS) < 0) {
                fprintf(stderr, "skipping a file that changes while it is read: %s\n", strerror(errno));
                return;
        }
        grow_fd = openat(tree, "file", O_WRONLY | O_APPEND | O_CLOEXEC);
        check(grow_fd >= 0);
        check_eq(sigaction(SIGIO, &append, &old), 0);
        check_eq(fcntl(watch, F_SETOWN_EX, &owner), 0);
        check_eq(fcntl(watch, F_SETFL, O_ASYNC | O_NONBLOCK), 0);

        r = write_manifest(o, fd, tree, UAPI16_ADD_NONE, &report, &e);

        check_eq(close(watch), 0);
        watch = -1;
        check_eq(sigaction(SIGIO, &old, NULL), 0);
        check_eq(close(grow_fd), 0);
        grow_fd = -1;
        if (!grown) {
                fprintf(stderr, "skipping a file that changes while it is read: no signal for its read\n");
                return;
        }
        check_error(r, e, UAPI16_ERROR_CHANGED, ESTALE, "file", 0);
        check(!report);
        check_eq(size_of(fd), 0);
        e = uapi16_error_free(e);

        /* Once it changes no more, it is a file like any other. */
        check_eq(write_manifest(o, fd, tree, UAPI16_ADD_NONE, &report, &e), 0);
        check_eq(bytes_of(report), 10);
        check(!e);
}

/* Whether the kernel tells what the file system of the directory `dir`
 * identifies itself with: not before Linux 6.9, and not for btrfs, which
 * keeps its UUID to itself. */
static bool tells_fs_uuid(int dir) {
        struct fs_uuid told = {};

        return ioctl(dir, GET_FS_UUID, &told) == 0;
}

static void test_errors(void) {
        _cleanup_(closep) int tree = make_tree("errors"), out = make_dir(tmp_fd, "errors-out");
        _cleanup_(closep) int file = openat(tree, "a/file", O_RDONLY | O_CLOEXEC), fd = scratch_file();
        _cleanup_(closep) int path = openat(tree, "a/file", O_PATH | O_CLOEXEC);
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *w = NULL, *none = NULL;
        _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *report = NULL;
        _cleanup_(uapi16_reader_freep) uapi16_reader *no_reader = NULL;
        _cleanup_(uapi16_writer_freep) uapi16_writer *no_records = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *x = make_hello("x");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *other = make_object("x");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *below = make_object("x/y");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *directory = make_object("x");
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        _cleanup_(freep) char *taken = NULL;
        size_t taken_size;
        int r;

        check(file >= 0 && path >= 0);
        check_eq(uapi16_file_object_set_type(directory, S_IFDIR), 0);

        /* UAPI16_ERROR_IO: a system call failed, with its errno. A manifest
         * can't be read from a directory, which the first read finds, and
         * none can be written to a descriptor that is open for reading. */
        check_eq(uapi16_reader_open(tree, &no_reader, &e), 0);
        r = read_first(no_reader, &e);
        check_error(r, e, UAPI16_ERROR_IO, EISDIR, NULL, CHECK_RECORD);
        check_record(e, 0);
        e = uapi16_error_free(e);
        no_reader = uapi16_reader_free(no_reader);
        r = new_and_begin(file, NULL, NULL, NULL, &no_records, &e);
        check_error(r, e, UAPI16_ERROR_IO, EBADF, NULL, CHECK_RECORD);
        e = uapi16_error_free(e);
        r = write_manifest(o, file, tree, UAPI16_ADD_NONE, &report, &e);
        check_error(r, e, UAPI16_ERROR_IO, EBADF, NULL, 0);
        e = uapi16_error_free(e);
        check(!no_reader && !no_records && !report);

        /* UAPI16_ERROR_IO with EFBIG: a regular file of more than 1 TiB,
         * where its data is hashed, also for the names of one file alone.
         * Nothing of it is read for that. Where its data is not hashed it
         * is a file like any other. A limit on the size of a file, or a
         * file system that has no room for one this sparse, leaves nothing
         * to test. */
        {
                const features_t unhashed = FEATURES(UAPI16_FEATURE_MODE, UAPI16_FEATURE_SIZE,
                                                          UAPI16_FEATURE_HARDLINK);
                _cleanup_(closep) int top = make_dir(tmp_fd, "errors-large"), large = -1;
                const off_t more = (off_t) (HASHED_MAX + 1);
                struct rlimit limit;

                large = openat(top, "large", O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
                check(large >= 0);
                check_eq(getrlimit(RLIMIT_FSIZE, &limit), 0);
                if (limit.rlim_cur != RLIM_INFINITY && limit.rlim_cur < (rlim_t) more)
                        fprintf(stderr, "skipping a file of more than 1 TiB: the limit on the size of a "
                                        "file is %" PRIu64 " bytes\n",
                                (uint64_t) limit.rlim_cur);
                else if (ftruncate(large, more) < 0)
                        fprintf(stderr, "skipping a file of more than 1 TiB: %s\n", strerror(errno));
                else {
                        r = write_manifest(o, fd, top, UAPI16_ADD_NONE, &report, &e);
                        check_error(r, e, UAPI16_ERROR_IO, EFBIG, "large", 0);
                        e = uapi16_error_free(e);
                        check_eq(size_of(fd), 0);

                        check_eq(set_features(o, unhashed), 0);
                        check_eq(write_manifest(o, fd, top, UAPI16_ADD_NONE, &report, &e), 0);
                        check_eq(files_of(report), 1);
                        check_eq(bytes_of(report), HASHED_MAX + 1);
                        report = uapi16_manifest_report_free(report);
                        empty(fd);

                        check_eq(linkat(top, "large", top, "large-too", 0), 0);
                        r = write_manifest(o, fd, top, UAPI16_ADD_NONE, &report, &e);
                        check_eq(r, -EFBIG);
                        check_eq(uapi16_error_kind(e), UAPI16_ERROR_IO);
                        check_eq(uapi16_error_errno(e), EFBIG);
                        check(strcmp(uapi16_error_path(e), "large") == 0 ||
                              strcmp(uapi16_error_path(e), "large-too") == 0);
                        e = uapi16_error_free(e);
                        check_eq(size_of(fd), 0);
                        check_eq(set_features(o, FEATURES(DEFAULT_FEATURES)), 0);
                }
        }

        /* A directory that can't be listed fails the walk of its tree, and
         * no manifest is written of a part of it. Nothing stops root from
         * listing one. */
        if (geteuid() == 0)
                fprintf(stderr, "skipping a directory that can't be listed: nothing stops root\n");
        else {
                _cleanup_(closep) int locked = make_dir(tree, "locked");

                check_eq(fchmodat(tree, "locked", 0, 0), 0);
                r = write_manifest(o, fd, tree, UAPI16_ADD_NONE, &report, &e);
                check_error(r, e, UAPI16_ERROR_IO, EACCES, "locked", 0);
                e = uapi16_error_free(e);
                r = create_manifest(o, out, "locked.manifest", tree, UAPI16_ADD_NONE, &report, &e);
                check_error(r, e, UAPI16_ERROR_IO, EACCES, "locked", 0);
                e = uapi16_error_free(e);
                check(!report);
                check_eq(size_of(fd), 0);
                check_eq(count_entries(tmp_fd, "errors-out"), 0);
                check_eq(unlinkat(tree, "locked", AT_REMOVEDIR), 0);
        }

        /* UAPI16_ERROR_EXISTS: the name of a new file is taken, when the
         * writer is made or by the time it finishes. What has the name
         * stays as it is. */
        make_file(out, "taken", "mine");
        check_eq(symlinkat("nowhere", out, "dangling"), 0);
        r = uapi16_manifest_writer_create_at(o, out, "taken", &none, &e);
        check_error(r, e, UAPI16_ERROR_EXISTS, EEXIST, NULL, 0);
        e = uapi16_error_free(e);
        r = uapi16_manifest_writer_create_at(o, out, "dangling", &none, &e);
        check_error(r, e, UAPI16_ERROR_EXISTS, EEXIST, NULL, 0);
        e = uapi16_error_free(e);
        check(!none && !report);
        check_eq(uapi16_manifest_writer_create_at(o, out, "later", &w, &e), 0);
        check_eq(uapi16_manifest_writer_add_object(w, x, &e), 0);
        make_file(out, "later", "mine as well");
        r = uapi16_manifest_writer_finish(w, &report, &e);
        check_error(r, e, UAPI16_ERROR_EXISTS, EEXIST, NULL, 0);
        e = uapi16_error_free(e);
        check(!report);
        w = uapi16_manifest_writer_free(w);
        taken = read_file(out, "later", &taken_size);
        check_str(taken, "mine as well");

        /* UAPI16_ERROR_DUPLICATE: two different file objects of one name.
         * A directory and a file that is none are two as well. */
        w = open_writer(o);
        check_eq(uapi16_manifest_writer_add_object(w, x, &e), 0);
        check_eq(uapi16_manifest_writer_add_object(w, other, &e), 0);
        r = uapi16_manifest_writer_finish(w, &report, &e);
        check_error(r, e, UAPI16_ERROR_DUPLICATE, EEXIST, "x", 0);
        e = uapi16_error_free(e);
        w = uapi16_manifest_writer_free(w);
        w = open_writer(o);
        check_eq(uapi16_manifest_writer_add_object(w, directory, &e), 0);
        check_eq(uapi16_manifest_writer_add_object(w, x, &e), 0);
        r = uapi16_manifest_writer_finish(w, &report, &e);
        check_error(r, e, UAPI16_ERROR_DUPLICATE, EEXIST, "x", 0);
        e = uapi16_error_free(e);
        check(!report);
        w = uapi16_manifest_writer_free(w);

        /* UAPI16_ERROR_NOT_DIRECTORY: a file that is not a directory is
         * where a directory is needed. The top of a tree is a directory,
         * whatever its descriptor was opened for. */
        r = write_manifest(o, fd, file, UAPI16_ADD_NONE, &report, &e);
        check_error(r, e, UAPI16_ERROR_NOT_DIRECTORY, ENOTDIR, "", 0);
        e = uapi16_error_free(e);
        r = create_manifest(o, out, "of-a-file", path, UAPI16_ADD_NONE, &report, &e);
        check_error(r, e, UAPI16_ERROR_NOT_DIRECTORY, ENOTDIR, "", 0);
        e = uapi16_error_free(e);
        check_eq(size_of(fd), 0);

        /* A file object that is not a directory and that one was added
         * below fails when the writer finishes, in whatever order they
         * came. */
        w = open_writer(o);
        check_eq(uapi16_manifest_writer_add_object(w, below, &e), 0);
        check_eq(uapi16_manifest_writer_add_object(w, x, &e), 0);
        r = uapi16_manifest_writer_finish(w, &report, &e);
        check_error(r, e, UAPI16_ERROR_NOT_DIRECTORY, ENOTDIR, "x", 0);
        e = uapi16_error_free(e);
        check(!report);
        w = uapi16_manifest_writer_free(w);

        /* UAPI16_ERROR_FEATURE_UNAVAILABLE: a feature that can't be read here,
         * such as a DOS attribute of a file system that is not FAT. */
        r = set_features(o, FEATURES(DEFAULT_FEATURES, UAPI16_FEATURE_FLAG_HIDDEN));
        check_eq(r, 0);
        r = write_manifest(o, fd, tree, UAPI16_ADD_NONE, &report, &e);
        if (r == 0) {
                fprintf(stderr, "skipping UAPI16_ERROR_FEATURE_UNAVAILABLE: the temporary directory is on FAT\n");
                report = uapi16_manifest_report_free(report);
                empty(fd);
        } else {
                check_error(r, e, UAPI16_ERROR_FEATURE_UNAVAILABLE, EOPNOTSUPP, "", CHECK_FEATURE);
                check_eq(uapi16_error_feature(e), UAPI16_FEATURE_FLAG_HIDDEN);
                check_eq(size_of(fd), 0);
                e = uapi16_error_free(e);

                /* Where only what the file systems provide is recorded, the
                 * feature is dropped from the manifest instead, which does
                 * not declare it, and the report says so. */
                r = write_manifest(o, fd, tree, UAPI16_ADD_ONLY_AVAILABLE_FEATURES, &report, &e);
                check_eq(r, 0);
                {
                        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = open_reader(fd);

                        check_dropped(report, FEATURES(UAPI16_FEATURE_FLAG_HIDDEN));
                        check_eq(fields_omitted_of(report), 0);
                        check_recorded(root_of(reader), FEATURES(DEFAULT_FEATURES));
                        check_dropped(NULL, features_none());
                }
                report = uapi16_manifest_report_free(report);
                empty(fd);
        }
        e = uapi16_error_free(e);

        /* The UUID and the volume serial number of the file system are no
         * such features: a file system need not have them. A manifest that
         * records them is written of a tree whose file system has none. Its
         * root says nothing of what is not there, and the report counts
         * nothing as left out but a UUID the kernel doesn't tell. No file
         * system has both. */
        r = set_features(o, FEATURES(DEFAULT_FEATURES, UAPI16_FEATURE_FS_UUID, UAPI16_FEATURE_FAT_SERIAL));
        check_eq(r, 0);
        check_eq(write_manifest(o, fd, tree, UAPI16_ADD_NONE, &report, &e), 0);
        {
                _cleanup_(uapi16_reader_freep) uapi16_reader *reader = open_reader(fd);
                const uapi16_file_object *root = root_of(reader);
                uapi16_uuid_t uuid;
                uint32_t serial = 77;
                int no_uuid, no_serial;

                check_recorded(root_of(reader), FEATURES(DEFAULT_FEATURES, UAPI16_FEATURE_FS_UUID,
                                                UAPI16_FEATURE_FAT_SERIAL));
                no_uuid = uapi16_file_object_fs_uuid(root, &uuid);
                no_serial = uapi16_file_object_fat_serial(root, &serial);
                check(no_uuid == 0 || no_uuid == -ENODATA);
                check(no_serial == 0 || no_serial == -ENODATA);
                check(no_uuid == -ENODATA || no_serial == -ENODATA);
                /* What the file system does not have is not there, and
                 * leaves nothing out. A UUID the kernel doesn't tell is left
                 * out: one of btrfs, or any before Linux 6.9. */
                check_eq(fields_omitted_of(report), tells_fs_uuid(tree) ? 0 : 1);
                report = uapi16_manifest_report_free(report);
                empty(fd);

                /* Where only what the file systems provide is recorded, a
                 * UUID the kernel doesn't tell drops its feature instead, and
                 * nothing counts as left out. That the file system has no
                 * volume serial number is an answer, which keeps its feature
                 * declared. */
                check_eq(write_manifest(o, fd, tree, UAPI16_ADD_ONLY_AVAILABLE_FEATURES, &report, &e), 0);
                {
                        _cleanup_(uapi16_reader_freep) uapi16_reader *available = open_reader(fd);
                        features_t kept = FEATURES(DEFAULT_FEATURES, UAPI16_FEATURE_FAT_SERIAL);
                        bool unknown_uuid = !tells_fs_uuid(tree);

                        check_eq(uapi16_manifest_report_feature_dropped(report, UAPI16_FEATURE_FS_UUID), unknown_uuid);
                        check(!uapi16_manifest_report_feature_dropped(report, UAPI16_FEATURE_FAT_SERIAL));
                        check_eq(fields_omitted_of(report), 0);
                        if (!unknown_uuid)
                                kept = WITH(kept, UAPI16_FEATURE_FS_UUID);
                        check_recorded(root_of(available), kept);
                }
        }
        report = uapi16_manifest_report_free(report);
        empty(fd);

        /* Without the root the manifest is written as well, with a root
         * that says nothing of them. Nothing was left out of a root that
         * was not read. */
        check_eq(uapi16_manifest_writer_open(o, fd, &w, &e), 0);
        check_eq(uapi16_manifest_writer_add_object(w, x, &e), 0);
        check_eq(uapi16_manifest_writer_finish(w, &report, &e), 0);
        check_eq(files_of(report), 1);
        check_eq(fields_omitted_of(report), 0);
        report = uapi16_manifest_report_free(report);
        w = uapi16_manifest_writer_free(w);
        {
                _cleanup_(uapi16_reader_freep) uapi16_reader *reader = open_reader(fd);
                const uapi16_file_object *root = root_of(reader);
                uapi16_uuid_t uuid;
                uint32_t serial = 77;

                check_recorded(root_of(reader), FEATURES(DEFAULT_FEATURES, UAPI16_FEATURE_FS_UUID,
                                                UAPI16_FEATURE_FAT_SERIAL));
                check_stated(root, features_none());
                check_eq(uapi16_file_object_fs_uuid(root, &uuid), -ENODATA);
                check_eq(uapi16_file_object_fat_serial(root, &serial), -ENODATA);
                check_eq(serial, 77);
        }
        empty(fd);

        /* UAPI16_ERROR_MISSING_PARENT: a directory that was not added, where
         * the features need what it would record. The root is one. */
        r = set_features(o, FEATURES(DEFAULT_FEATURES, UAPI16_FEATURE_READ_ONLY));
        check_eq(r, 0);
        w = open_writer(o);
        check_eq(uapi16_manifest_writer_add_object(w, x, &e), 0);
        r = uapi16_manifest_writer_finish(w, &report, &e);
        check_error(r, e, UAPI16_ERROR_MISSING_PARENT, ENOENT, "", 0);
        e = uapi16_error_free(e);
        check(!report);
        w = uapi16_manifest_writer_free(w);

        /* With the root added, it is the directory of a file object that
         * was not added itself. */
        {
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *root = make_object("");

                w = open_writer(o);
                check_eq(uapi16_manifest_writer_add_object(w, root, &e), 0);
                check_eq(uapi16_file_object_set_name(below, "parent/x", &e), 0);
                check_eq(uapi16_manifest_writer_add_object(w, below, &e), 0);
                r = uapi16_manifest_writer_finish(w, &report, &e);
                check_error(r, e, UAPI16_ERROR_MISSING_PARENT, ENOENT, "parent", 0);
                e = uapi16_error_free(e);
                check(!report);
                w = uapi16_manifest_writer_free(w);
        }
}

/*
 * Makes the directory `name` in `dir_fd` with a file in it that has more in
 * its extended attributes than a record of a manifest has room for, and
 * returns the directory. Where the file system does not take that much, it
 * leaves nothing behind and returns -1, with the error in errno.
 */
static int make_large(int dir_fd, const char *name) {
        _cleanup_(freep) char *value = malloc(XATTR_VALUE_SIZE);
        _cleanup_(closep) int file = -1;
        int tree = make_dir(dir_fd, name), refused;
        char attribute[32];

        make_file(tree, "file", "");
        file = openat(tree, "file", O_RDONLY | O_CLOEXEC);
        check(file >= 0 && value);
        memset(value, 'x', XATTR_VALUE_SIZE);
        for (size_t i = 0; i * XATTR_VALUE_SIZE <= RECORD_MAX; i++) {
                snprintf(attribute, sizeof(attribute), "user.large-%03zu", i);
                if (fsetxattr(file, attribute, value, XATTR_VALUE_SIZE, 0) < 0) {
                        refused = errno;
                        close(tree);
                        remove_tree(dir_fd, name);
                        errno = refused;
                        return -1;
                }
        }
        return tree;
}

/*
 * UAPI16_ERROR_TOO_LARGE: a file with more in its extended attributes than
 * a record of a manifest has room for. A file object of a caller has that
 * much wherever it is given it, and a writer refuses it and goes on. A
 * reader refuses a record that large, and names it. A walk finds such a
 * file where the file system of the temporary directory takes that much.
 * Where it does not, as ext4 does not, the file is made on the tmpfs of
 * /dev/shm. Where that does not take it either, the walk has nothing to
 * test.
 */
static void test_too_large(void) {
        _cleanup_(closep) int tree = -1, memory = -1, out = scratch_file(), written = scratch_file();
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *w = NULL;
        _cleanup_(uapi16_writer_freep) uapi16_writer *records = NULL;
        _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *report = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *large = make_object("large");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *literal = make_object("literal");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *small = make_object("small");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *root = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL, *walked = NULL;
        _cleanup_(freep) char *value = malloc(RECORD_MAX);
        static const char head[] = ROOT RS "{\"name\":\"large\",\"pad\":\"", tail[] = "\"}\n" TRAILER;
        const size_t text_size = sizeof(head) - 1 + RECORD_MAX + sizeof(tail) - 1;
        _cleanup_(freep) char *text = malloc(text_size);
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        uapi16_file_object *none = NULL;
        char memory_path[] = MEMORY_TEMPLATE;
        size_t before;
        int r, walk;

        check(value && text);
        memset(value, 'x', RECORD_MAX);
        check_eq(uapi16_file_object_add_user_xattr(large, "large", value, RECORD_MAX), 0);
        check_eq(uapi16_file_object_set_user_xattrs(small, no_xattrs, 0), 0);

        /* A writer of records whose root records the attributes. */
        root = make_root(FEATURES(DEFAULT_FEATURES, UAPI16_FEATURE_USER_XATTR));
        records = begin_records(root, written);
        before = size_of(written);
        r = uapi16_writer_write_file(records, large, &e);
        check_error(r, e, UAPI16_ERROR_TOO_LARGE, E2BIG, "large", CHECK_RECORD | CHECK_PROBLEM);
        check_eq(uapi16_error_manifest_problem(e), UAPI16_MANIFEST_PROBLEM_RECORD_TOO_LARGE);
        check_str(problem_name(e), "recordTooLarge");
        e = uapi16_error_free(e);
        check_eq(size_of(written), before);
        check_eq(uapi16_writer_write_file(records, small, &e), 0);
        check_eq(uapi16_writer_finish(records, &e), 0);

        /* A file object with that much data in the manifest is too large
         * as well. It is not added, and the writer is as it was. */
        check_eq(set_features(o, FEATURES(DEFAULT_FEATURES)), 0);
        check_eq(set_literal(literal, value, RECORD_MAX), 0);
        w = open_writer(o);
        r = uapi16_manifest_writer_add_object(w, literal, &e);
        check_error(r, e, UAPI16_ERROR_TOO_LARGE, E2BIG, "literal", CHECK_PROBLEM);
        check_str(problem_name(e), "recordTooLarge");
        e = uapi16_error_free(e);
        check_listed(w, 0, 1, 0);

        /* A reader refuses such a record before it reads what it holds,
         * and names the record, the one behind the root. */
        memcpy(text, head, sizeof(head) - 1);
        memcpy(text + sizeof(head) - 1, value, RECORD_MAX);
        memcpy(text + sizeof(head) - 1 + RECORD_MAX, tail, sizeof(tail) - 1);
        check_eq(uapi16_reader_open_memory(text, text_size, &reader, &e), 0);
        read_root(reader);
        r = uapi16_reader_next(reader, &none, &e);
        check(!none);
        check_error(r, e, UAPI16_ERROR_TOO_LARGE, E2BIG, NULL, CHECK_RECORD | CHECK_PROBLEM);
        check_record(e, 1);
        check_eq(uapi16_error_manifest_problem(e), UAPI16_MANIFEST_PROBLEM_RECORD_TOO_LARGE);
        check_str(uapi16_error_message(e), "manifest record 1: the record exceeds 4194304 bytes");
        e = uapi16_error_free(e);

        tree = make_large(tmp_fd, "large");
        if (tree < 0) {
                int refused = errno, again;
                bool made = mkdtemp(memory_path);

                if (made)
                        memory = open(memory_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
                if (memory >= 0)
                        tree = make_large(memory, "large");
                if (tree < 0) {
                        again = errno;
                        if (made)
                                check_eq(rmdir(memory_path), 0);
                        fprintf(stderr, "skipping UAPI16_ERROR_TOO_LARGE of a tree: the temporary "
                                        "directory: %s, ",
                                strerror(refused));
                        fprintf(stderr, "%s: %s\n", MEMORY_DIR, strerror(again));
                        return;
                }
        }

        r = set_features(o, FEATURES(DEFAULT_FEATURES, UAPI16_FEATURE_USER_XATTR));
        check_eq(r, 0);
        walk = write_manifest(o, out, tree, UAPI16_ADD_NONE, &report, &walked);

        /* What is in memory goes before anything is checked, so that a
         * check that fails leaves nothing there. */
        if (memory >= 0) {
                remove_tree(memory, "large");
                check_eq(rmdir(memory_path), 0);
        }
        check_error(walk, walked, UAPI16_ERROR_TOO_LARGE, E2BIG, "file", CHECK_PROBLEM);
        check_str(problem_name(walked), "recordTooLarge");
        check(!report);
        check_eq(size_of(out), 0);
}

/* Writes "deny" or a map of one ID to a file of /proc/self. */
static bool write_proc(const char *path, const char *text) {
        int fd = open(path, O_WRONLY | O_CLOEXEC);
        bool written;

        if (fd < 0)
                return false;
        written = write(fd, text, strlen(text)) == (ssize_t) strlen(text);
        close(fd);
        return written;
}

/* Makes a user and a mount namespace for the process, in which it can
 * mount. `uid` and `gid` are the IDs it had. Says whether it could. */
static bool own_namespace(uid_t uid, gid_t gid) {
        char map[64];

        if (unshare(CLONE_NEWUSER | CLONE_NEWNS) < 0)
                return false;
        snprintf(map, sizeof(map), "0 %u 1", (unsigned) uid);
        if (!write_proc("/proc/self/uid_map", map) || !write_proc("/proc/self/setgroups", "deny"))
                return false;
        snprintf(map, sizeof(map), "0 %u 1", (unsigned) gid);
        if (!write_proc("/proc/self/gid_map", map))
                return false;
        return mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) == 0;
}

/*
 * What the child of test_loop() does, which returns what it exits with:
 * it makes a user and a mount namespace for itself, mounts the tree
 * `source` once more at `target` inside it, and walks the tree.
 */
static int loop_in_namespace(const char *source, const char *target, uid_t uid, gid_t gid) {
        _cleanup_(closep) int tree = -1, fd = scratch_file();
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *report = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        int r;

        if (!own_namespace(uid, gid))
                return EXIT_SKIPPED;
        /* The descriptors from before are of the mounts of the parent, so
         * the tree is opened in this namespace. */
        check_eq(mount(source, target, NULL, MS_BIND, NULL), 0);
        tree = open(source, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        check(tree >= 0);

        /* Without crossing it, the mount point is an empty directory. */
        check_eq(write_manifest(o, fd, tree, UAPI16_ADD_NONE, &report, &e), 0);
        check_eq(directories_of(report), 3);
        check_eq(files_of(report), 1);
        report = uapi16_manifest_report_free(report);
        empty(fd);

        /* A walk that crosses it comes to a directory that is one of the
         * directories it is in, and no manifest is written. */
        r = write_manifest(o, fd, tree, UAPI16_ADD_CROSS_MOUNTS, &report, &e);
        check_error(r, e, UAPI16_ERROR_LOOP, ELOOP, "x/again", 0);
        check(!report);
        check_eq(size_of(fd), 0);
        return EXIT_SUCCESS;
}

/*
 * UAPI16_ERROR_LOOP: a mount that shows a directory again inside itself,
 * for a walk that crosses mount points. The mount needs a user and a mount
 * namespace, which a child makes for itself. Where it can't, there is
 * nothing to test.
 */
static void test_loop(void) {
        _cleanup_(closep) int tree = make_dir(tmp_fd, "loop"), x = make_dir(tree, "x");
        _cleanup_(closep) int again = make_dir(x, "again");
        char source[PATH_MAX], target[PATH_MAX];
        int status;
        pid_t pid;

        make_file(x, "file", "");
        check((size_t) snprintf(source, sizeof(source), "%s/loop", tmp_path) < sizeof(source));
        check((size_t) snprintf(target, sizeof(target), "%s/loop/x/again", tmp_path) < sizeof(target));
        fflush(NULL);
        pid = fork();
        check(pid >= 0);
        if (pid == 0) {
                int code = loop_in_namespace(source, target, getuid(), getgid());

                fflush(NULL);
                _exit(code);
        }
        check_eq(waitpid(pid, &status, 0), pid);
        check(WIFEXITED(status));
        if (WEXITSTATUS(status) == EXIT_SKIPPED)
                fprintf(stderr, "skipping UAPI16_ERROR_LOOP: no user namespace that can mount here\n");
        else
                check_eq(WEXITSTATUS(status), EXIT_SUCCESS);
}

/* Checks that the descriptor `fd` is open. */
static void check_open(int fd) {
        check(fcntl(fd, F_GETFD) != -1);
}

/*
 * Descriptors are borrowed. What is made from one has it on loan until it
 * is freed, and never closes it: a writer, a writer of records, a reader
 * and a directory. The descriptor of the caller is open and works once the
 * object finished and once it is freed, with a finish or without one, and
 * the library makes no duplicate of it: the process has as many
 * descriptors with the object as without. The walk of
 * uapi16_manifest_writer_add_tree() has the top of its tree for the call.
 * A call that fails to make its object leaves the descriptor with the
 * caller.
 */
/*
 * What the child of test_no_uuid() does, which returns what it exits with:
 * it makes a user and a mount namespace for itself, mounts a ramfs, a file
 * system without a UUID, at `target` inside it, and writes the manifest of
 * a tree there.
 */
static int no_uuid_in_namespace(const char *target, uid_t uid, gid_t gid) {
        _cleanup_(closep) int tree = -1, fd = scratch_file();
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *report = NULL;
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        uapi16_uuid_t uuid;

        if (!own_namespace(uid, gid) || mount("none", target, "ramfs", 0, NULL) < 0)
                return EXIT_SKIPPED;
        tree = open(target, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        check(tree >= 0);
        make_file(tree, "file", "hello");

        check_eq(set_features(o, FEATURES(DEFAULT_FEATURES, UAPI16_FEATURE_FS_UUID)), 0);
        check_eq(write_manifest(o, fd, tree, UAPI16_ADD_NONE, &report, &e), 0);
        check_eq(files_of(report), 1);
        check_eq(fields_omitted_of(report), 0);
        reader = open_reader(fd);
        check_recorded(root_of(reader), FEATURES(DEFAULT_FEATURES, UAPI16_FEATURE_FS_UUID));
        check_eq(uapi16_file_object_fs_uuid(root_of(reader), &uuid), -ENODATA);
        return EXIT_SUCCESS;
}

/* A manifest that records the UUID of the file system is written of a tree
 * on a file system that has none. Its root says nothing of it, and the
 * report counts no field that was left out. */
static void test_no_uuid(void) {
        _cleanup_(closep) int target = make_dir(tmp_fd, "no-uuid");
        char path[PATH_MAX];
        int status;
        pid_t pid;

        check((size_t) snprintf(path, sizeof(path), "%s/no-uuid", tmp_path) < sizeof(path));
        fflush(NULL);
        pid = fork();
        check(pid >= 0);
        if (pid == 0) {
                int code = no_uuid_in_namespace(path, getuid(), getgid());

                fflush(NULL);
                _exit(code);
        }
        check_eq(waitpid(pid, &status, 0), pid);
        check(WIFEXITED(status));
        if (WEXITSTATUS(status) == EXIT_SKIPPED)
                fprintf(stderr, "skipping a file system without a UUID: no user namespace that can mount here\n");
        else
                check_eq(WEXITSTATUS(status), EXIT_SUCCESS);
}

/* The directory on FAT that the tests of the crate use, where there is
 * one. */
#define FAT_DIR "UAPI16_TEST_FAT_DIR"

/* A new file that is in its directory `dir` under a temporary name until
 * all of its manifest is written, since nothing gave it a file without a
 * name. A child that frees the writer leaves that name alone: the parent
 * finishes, and the file has its name. `dir` is empty before and after. */
static void check_freed_in_a_child(int dir) {
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *w = NULL;
        _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *report = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *file = make_object("file");
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        int status;
        pid_t pid;

        check_eq(set_features(o, FEATURES(UAPI16_FEATURE_MODE)), 0);
        check_eq(uapi16_file_object_set_mode(file, S_IFREG | 0644), 0);
        check_eq(uapi16_manifest_writer_create_at(o, dir, "manifest", &w, &e), 0);
        check_eq(uapi16_manifest_writer_add_object(w, file, &e), 0);
        check_eq(count_entries(dir, "."), 1);
        check_eq(faccessat(dir, "manifest", F_OK, 0), -1);
        fflush(NULL);
        pid = fork();
        check(pid >= 0);
        if (pid == 0) {
                uapi16_manifest_writer_free(w);
                /* Its copies of the two others as well, so that it leaves
                 * nothing behind that a check for leaks would find. */
                uapi16_file_object_free(file);
                uapi16_manifest_options_free(o);
                _exit(EXIT_SUCCESS);
        }
        check_eq(waitpid(pid, &status, 0), pid);
        check(WIFEXITED(status));
        check_eq(WEXITSTATUS(status), EXIT_SUCCESS);
        check_eq(count_entries(dir, "."), 1);
        check_eq(uapi16_manifest_writer_finish(w, &report, &e), 0);
        check_eq(files_of(report), 1);
        check_eq(count_entries(dir, "."), 1);
        check_eq(faccessat(dir, "manifest", F_OK, 0), 0);
        check_eq(unlinkat(dir, "manifest", 0), 0);
}

static bool wipes_on_fork(void);

/* A tree on FAT, which has a volume serial number and no UUID: a manifest
 * that records both has the serial, and the report counts the UUID it does
 * not have as no field that was left out. */
static void test_fat(void) {
        const char *fat = getenv(FAT_DIR);
        _cleanup_(closep) int tree = -1, fd = scratch_file();
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *report = NULL;
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        const features_t features = FEATURES(UAPI16_FEATURE_MODE, UAPI16_FEATURE_FS_UUID,
                                                  UAPI16_FEATURE_FAT_SERIAL);
        static const char freed[] = "uapi16-capi-freed";
        _cleanup_(closep) int out = -1;
        const uapi16_file_object *root;
        uapi16_uuid_t uuid;
        uint32_t serial;

        if (!fat || !*fat) {
                fprintf(stderr, "skipping a tree on FAT: " FAT_DIR " names none\n");
                return;
        }
        tree = open(fat, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        check(tree >= 0);
        check_eq(set_features(o, features), 0);
        check_eq(write_manifest(o, fd, tree, UAPI16_ADD_NONE, &report, &e), 0);
        check_eq(fields_omitted_of(report), 0);
        reader = open_reader(fd);
        check_recorded(root_of(reader), features);
        root = root_of(reader);
        check_eq(uapi16_file_object_fat_serial(root, &serial), 0);
        check_eq(uapi16_file_object_fs_uuid(root, &uuid), -ENODATA);
        reader = uapi16_reader_free(reader);
        report = uapi16_manifest_report_free(report);
        empty(fd);

        /* Where only what the file system provides is recorded, FAT keeps
         * its DOS attributes and its volume serial number, and that it has
         * no UUID is an answer, which keeps the feature declared: nothing is
         * dropped. */
        check_eq(set_features(o, FEATURES(UAPI16_FEATURE_MODE, UAPI16_FEATURE_FS_UUID, UAPI16_FEATURE_FAT_SERIAL,
                                          UAPI16_FEATURE_FLAG_HIDDEN, UAPI16_FEATURE_FLAG_ARCHIVE)),
                 0);
        check_eq(write_manifest(o, fd, tree, UAPI16_ADD_ONLY_AVAILABLE_FEATURES, &report, &e), 0);
        check_dropped(report, features_none());
        check_eq(fields_omitted_of(report), 0);
        reader = open_reader(fd);
        check_recorded(root_of(reader), FEATURES(UAPI16_FEATURE_MODE, UAPI16_FEATURE_FS_UUID, UAPI16_FEATURE_FAT_SERIAL,
                                        UAPI16_FEATURE_FLAG_HIDDEN, UAPI16_FEATURE_FLAG_ARCHIVE));
        check_eq(uapi16_file_object_fat_serial(root_of(reader), &serial), 0);
        check_eq(uapi16_file_object_fs_uuid(root_of(reader), &uuid), -ENODATA);

        /* FAT has no O_TMPFILE, so a new file is in its directory under a
         * temporary name until all of its manifest is written. A child
         * that frees the writer leaves that name alone: the parent
         * finishes, and the file has its name. That takes a child that is
         * told. */
        if (!wipes_on_fork()) {
                fprintf(stderr, "skipping a new file on FAT: no memory that is wiped in a child here\n");
                return;
        }
        /* A run that was stopped can have left the directory behind. */
        if (faccessat(tree, freed, F_OK, AT_SYMLINK_NOFOLLOW) == 0)
                remove_tree(tree, freed);
        out = make_dir(tree, freed);
        check_freed_in_a_child(out);
        check_eq(unlinkat(tree, freed, AT_REMOVEDIR), 0);
}

static void test_descriptors(void) {
        _cleanup_(closep) int tree = make_tree("descriptors"), out = make_dir(tmp_fd, "descriptors-out");
        _cleanup_(closep) int sub = make_dir(out, "sub");
        _cleanup_(closep) int kept = openat(out, "kept", O_RDWR | O_CREAT | O_CLOEXEC, 0644);
        _cleanup_(closep) int records = openat(out, "records", O_RDWR | O_CREAT | O_CLOEXEC, 0644);
        _cleanup_(closep) int stream = openat(out, "streamed", O_RDWR | O_CREAT | O_CLOEXEC, 0644);
        _cleanup_(closep) int nothing = scratch_file();
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *for_partitions = make_options();
        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *w = NULL;
        _cleanup_(uapi16_writer_freep) uapi16_writer *writer = NULL;
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *file = make_hello("file");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *sized = make_object("");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *only = NULL;
        _cleanup_(freep) char *expected = NULL, *created = NULL, *streamed = NULL, *listed = NULL;
        _cleanup_(freep) char *written = NULL, *recorded = NULL;
        size_t before, expected_size, created_size, streamed_size, listed_size, written_size;
        size_t recorded_size, entries, begun, unfinished, held, held_below;
        struct stat st;
        char first = 0;
        int r;

        check(kept >= 0 && records >= 0 && stream >= 0);
        r = set_features(for_partitions, FEATURES(DEFAULT_FEATURES, UAPI16_FEATURE_GPT_LABEL));
        check_eq(r, 0);
        check_eq(uapi16_file_object_set_size(sized, 1), 0);
        expected = manifest_of(o, tree, UAPI16_ADD_NONE, &expected_size);
        before = open_descriptors();

        /* The walk has the top of its tree for the call: the top is open
         * when uapi16_manifest_writer_add_tree() returned, and the writer
         * holds as many descriptors as before, whether it writes to a new
         * file or to a descriptor of the caller. Once each writer finished
         * and is freed, the directory of the new file, the top of the tree
         * and what the manifest is written to are open, and the process has
         * as many descriptors as it had. The caller goes on with them: the
         * new file is found through its directory, and the manifest is
         * where the descriptor was. */
        check_eq(uapi16_manifest_writer_create_at(o, out, "m", &w, NULL), 0);
        held = open_descriptors() - before;
        check_eq(uapi16_manifest_writer_add_tree(w, tree, UAPI16_ADD_NONE, NULL), 0);
        check_open(tree);
        check_eq(open_descriptors() - before, held);
        check_eq(uapi16_manifest_writer_finish(w, NULL, NULL), 0);
        w = uapi16_manifest_writer_free(w);
        check_eq(uapi16_manifest_writer_open(o, stream, &w, NULL), 0);
        held = open_descriptors() - before;
        check_eq(uapi16_manifest_writer_add_tree(w, tree, UAPI16_ADD_NONE, NULL), 0);
        check_open(tree);
        check_eq(open_descriptors() - before, held);
        check_eq(uapi16_manifest_writer_finish(w, NULL, NULL), 0);
        w = uapi16_manifest_writer_free(w);
        check_open(out);
        check_open(tree);
        check_open(stream);
        check_eq(open_descriptors(), before);
        created = read_file(out, "m", &created_size);
        check_same(created, created_size, expected, expected_size);
        check_eq(lseek(stream, 0, SEEK_CUR), (off_t) expected_size);
        streamed = read_all(stream, &streamed_size);
        check_same(streamed, streamed_size, expected, expected_size);
        check_eq(fstatat(tree, "a/file", &st, 0), 0);

        /* A writer of a new file has the directory of the file on loan.
         * Nothing has the name before the writer finishes. Once it
         * finished, and once it is freed, the directory is open, and the
         * file is found through it. */
        check_eq(uapi16_manifest_writer_create_at(o, out, "listed", &w, NULL), 0);
        held = open_descriptors() - before;
        check_eq(uapi16_manifest_writer_add_object(w, file, NULL), 0);
        check_eq(fstatat(out, "listed", &st, 0), -1);
        check_eq(errno, ENOENT);
        check_eq(uapi16_manifest_writer_finish(w, NULL, NULL), 0);
        check_open(out);
        w = uapi16_manifest_writer_free(w);
        check_open(out);
        check_eq(open_descriptors(), before);
        listed = read_file(out, "listed", &listed_size);
        check_manifest(listed, listed_size);

        /* Where the name has several components, the library opens the
         * directory of the file itself: such a writer holds one descriptor
         * more than a writer of a file in the directory of the caller, and
         * that one is the library's to close. */
        check_eq(uapi16_manifest_writer_create_at(o, out, "sub/listed", &w, NULL), 0);
        held_below = open_descriptors() - before;
        check_eq(held_below, held + 1);
        check_eq(uapi16_manifest_writer_add_object(w, file, NULL), 0);
        check_eq(uapi16_manifest_writer_finish(w, NULL, NULL), 0);
        w = uapi16_manifest_writer_free(w);
        check_open(out);
        check_open(sub);
        check_eq(open_descriptors(), before);
        check_eq(fstatat(sub, "listed", &st, 0), 0);
        check_eq((size_t) st.st_size, listed_size);

        /* A writer that is freed instead leaves its directory open as
         * well, and nothing in it. */
        entries = count_entries(tmp_fd, "descriptors-out");
        check_eq(uapi16_manifest_writer_create_at(o, out, "abandoned", &w, NULL), 0);
        check_eq(uapi16_manifest_writer_add_object(w, file, NULL), 0);
        w = uapi16_manifest_writer_free(w);
        check_open(out);
        check_eq(open_descriptors(), before);
        check_eq(fstatat(out, "abandoned", &st, 0), -1);
        check_eq(errno, ENOENT);
        check_eq(count_entries(tmp_fd, "descriptors-out"), entries);

        /* What a writer writes its manifest to is the descriptor of the
         * caller, and no duplicate of it: the manifest goes where it
         * pointed to, and the caller writes on behind it. */
        check_eq(write(kept, "before\n", 7), 7);
        check_eq(uapi16_manifest_writer_open(o, kept, &w, NULL), 0);
        check_eq(open_descriptors(), before);
        check_eq(uapi16_manifest_writer_add_object(w, file, NULL), 0);
        check_eq(uapi16_manifest_writer_finish(w, NULL, NULL), 0);
        check_open(kept);
        w = uapi16_manifest_writer_free(w);
        check_open(kept);
        check_eq(open_descriptors(), before);
        check_eq(lseek(kept, 0, SEEK_CUR), (off_t) (7 + listed_size));
        check_eq(write(kept, "after\n", 6), 6);
        written = read_all(kept, &written_size);
        check_eq(written_size, 7 + listed_size + 6);
        check_eq(memcmp(written, "before\n", 7), 0);
        check_eq(memcmp(written + 7, listed, listed_size), 0);
        check_eq(memcmp(written + 7 + listed_size, "after\n", 6), 0);

        /* A writer that is freed before it finished leaves its descriptor
         * open too, and has written nothing to it. */
        check_eq(uapi16_manifest_writer_open(o, kept, &w, NULL), 0);
        check_eq(uapi16_manifest_writer_add_object(w, file, NULL), 0);
        w = uapi16_manifest_writer_free(w);
        check_open(kept);
        check_eq(open_descriptors(), before);
        check_eq(size_of(kept), written_size);
        check_eq(write(kept, "more\n", 5), 5);
        check_eq(size_of(kept), written_size + 5);

        /* The same for a writer of records, which writes every record
         * before its call returns. */
        check_eq(new_and_begin(records, NULL, NULL, NULL, &writer, NULL), 0);
        check_eq(open_descriptors(), before);
        begun = size_of(records);
        check(begun > 0);
        check_eq(uapi16_writer_write_file(writer, file, NULL), 0);
        check(size_of(records) > begun);
        check_eq(uapi16_writer_finish(writer, NULL), 0);
        check_eq(size_of(records), listed_size);
        check_open(records);
        writer = uapi16_writer_free(writer);
        check_open(records);
        check_eq(open_descriptors(), before);
        check_eq(lseek(records, 0, SEEK_CUR), (off_t) listed_size);
        recorded = read_all(records, &recorded_size);
        check_same(recorded, recorded_size, listed, listed_size);

        /* One that is freed before it finished leaves its descriptor open,
         * with the records it wrote, and the caller writes on behind
         * them. */
        check_eq(new_and_begin(nothing, NULL, NULL, NULL, &writer, NULL), 0);
        check_eq(uapi16_writer_write_file(writer, file, NULL), 0);
        unfinished = size_of(nothing);
        check(unfinished > 0 && unfinished < listed_size);
        writer = uapi16_writer_free(writer);
        check_open(nothing);
        check_eq(open_descriptors(), before);
        check_eq(size_of(nothing), unfinished);
        check_eq(write(nothing, "mine", 4), 4);
        check_eq(size_of(nothing), unfinished + 4);
        empty(nothing);

        /* What a reader reads its manifest from is the descriptor of the
         * caller as well. It is open once the reader read the trailer and
         * once the reader is freed, and the caller reads it again from its
         * start. */
        check_eq(lseek(records, 0, SEEK_SET), 0);
        check_eq(uapi16_reader_open(records, &reader, NULL), 0);
        check_eq(open_descriptors(), before);
        read_root(reader);
        only = next_object(reader, "file");
        check_ends(reader);
        check_open(records);
        reader = uapi16_reader_free(reader);
        check_open(records);
        check_eq(open_descriptors(), before);
        check_eq(lseek(records, 0, SEEK_SET), 0);
        check_eq(read(records, &first, 1), 1);
        check_eq(first, UAPI16_RECORD_SEPARATOR);

        /* So it is once a reader is freed that did not read to the end. */
        check_eq(lseek(records, 0, SEEK_SET), 0);
        check_eq(uapi16_reader_open(records, &reader, NULL), 0);
        reader = uapi16_reader_free(reader);
        check_open(records);
        check_eq(open_descriptors(), before);
        first = 0;
        check_eq(pread(records, &first, 1, 0), 1);
        check_eq(first, UAPI16_RECORD_SEPARATOR);

        /* A call that fails to make its object leaves the descriptor with
         * the caller: a name that is taken, options no writer is made for,
         * and a root no manifest can hold. A reader of a file that holds no
         * manifest finds that out where it reads, and leaves the
         * descriptor with the caller as well. Nothing is written, and no
         * file is made. */
        entries = count_entries(tmp_fd, "descriptors-out");
        check_eq(uapi16_manifest_writer_create_at(o, out, "listed", &w, NULL), -EEXIST);
        check_eq(uapi16_manifest_writer_create_at(for_partitions, out, "new", &w, NULL), -EINVAL);
        check_eq(uapi16_manifest_writer_open(for_partitions, kept, &w, NULL), -EINVAL);
        check_eq(uapi16_reader_open(nothing, &reader, NULL), 0);
        check_eq(read_first(reader, NULL), -EBADMSG);
        reader = uapi16_reader_free(reader);
        check_eq(new_and_begin(nothing, sized, NULL, NULL, &writer, NULL), -EBADMSG);
        check(!w && !reader && !writer);
        check_open(out);
        check_open(kept);
        check_open(nothing);
        check_eq(open_descriptors(), before);
        check_eq(size_of(nothing), 0);
        check_eq(size_of(kept), written_size + 5);
        check_eq(count_entries(tmp_fd, "descriptors-out"), entries);
        /* Each of them works as it did. */
        check_eq(write(nothing, "mine", 4), 4);
        check_eq(write(kept, "last\n", 5), 5);
        check_eq(fstatat(out, "kept", &st, 0), 0);
        check_eq((size_t) st.st_size, written_size + 10);

        /* The library kept none of its own. */
        check_open(tree);
        check_eq(open_descriptors(), before);
}

/*
 * A process that can open no descriptor. What is made from a descriptor of
 * the caller needs none of its own, so a reader and a writer of records
 * are made there and work. What a call fails for anyway, it
 * fails for there as well, and not for the want of a descriptor. A writer
 * that takes nothing more says so, and options with a feature of
 * partitions are refused, before either takes a descriptor. None of these
 * calls takes a descriptor away from the caller.
 */
static void test_no_descriptors(void) {
        _cleanup_(closep) int out = make_dir(tmp_fd, "limit-out");
        _cleanup_(closep) int fd = scratch_file(), manifest = manifest_file(ROOT FILE_OBJECT("a") TRAILER);
        _cleanup_(closep) int written = scratch_file();
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *for_partitions = make_options();
        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *finished = open_writer(o);
        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *none = NULL;
        _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *report = NULL;
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL, *no_reader = NULL;
        _cleanup_(uapi16_writer_freep) uapi16_writer *records = NULL, *no_records = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *file = make_hello("file");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *got = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        struct rlimit limit, few;
        int taken[DESCRIPTORS_MAX], r;
        size_t n = 0;

        r = set_features(for_partitions, FEATURES(DEFAULT_FEATURES, UAPI16_FEATURE_GPT_LABEL));
        check_eq(r, 0);
        check_eq(uapi16_manifest_writer_finish(finished, NULL, &e), 0);

        /* No descriptor is left from here on: the process may have few,
         * and has them all. */
        check_eq(getrlimit(RLIMIT_NOFILE, &limit), 0);
        few = limit;
        if (few.rlim_cur > DESCRIPTORS_MAX)
                few.rlim_cur = DESCRIPTORS_MAX;
        check_eq(setrlimit(RLIMIT_NOFILE, &few), 0);
        for (;;) {
                int next = open("/dev/null", O_RDONLY | O_CLOEXEC);

                if (next < 0)
                        break;
                check(n < ELEMENTSOF(taken));
                taken[n++] = next;
        }
        check_eq(errno, EMFILE);

        /* A reader reads its manifest from the descriptor of the caller,
         * and a writer of records writes to it: no duplicate is made, which
         * there is no room for. */
        check_eq(uapi16_reader_open(manifest, &reader, &e), 0);
        read_root(reader);
        check_eq(uapi16_reader_next(reader, &got, &e), UAPI16_READ_FILE);
        check_str(name_of(got), "a");
        check_eq(uapi16_reader_next(reader, &got, &e), UAPI16_READ_END);
        reader = uapi16_reader_free(reader);
        check_eq(new_and_begin(written, NULL, NULL, NULL, &records, &e), 0);
        check_eq(uapi16_writer_write_file(records, file, &e), 0);
        check_eq(uapi16_writer_finish(records, &e), 0);
        records = uapi16_writer_free(records);
        check(!e);
        check(size_of(written) > 0);

        /* A call that is not valid fails for that. */
        check_misuse(uapi16_manifest_writer_open(o, -1, &none, &e), &e, EBADF);
        check_misuse(uapi16_manifest_writer_open(o, fd, NULL, &e), &e, EINVAL);
        check_misuse(uapi16_reader_open(-1, &no_reader, &e), &e, EBADF);
        check_misuse(uapi16_reader_open(manifest, NULL, &e), &e, EINVAL);
        check_misuse(new_and_begin(-1, NULL, NULL, NULL, &no_records, &e), &e, EBADF);
        check_misuse(new_and_begin(fd, file, NULL, NULL, &no_records, &e), &e, EINVAL);
        check(!none && !no_reader && !no_records);

        /* Options with a feature of partitions make no writer, whatever
         * way it is made, and the error says which feature it is. */
        r = uapi16_manifest_writer_create_at(for_partitions, out, "m", &none, &e);
        check_error(r, e, UAPI16_ERROR_INVALID_ARGUMENT, EINVAL, NULL, CHECK_FEATURE);
        check_eq(uapi16_error_feature(e), UAPI16_FEATURE_GPT_LABEL);
        e = uapi16_error_free(e);
        r = uapi16_manifest_writer_open(for_partitions, fd, &none, &e);
        check_error(r, e, UAPI16_ERROR_INVALID_ARGUMENT, EINVAL, NULL, CHECK_FEATURE);
        check_eq(uapi16_error_feature(e), UAPI16_FEATURE_GPT_LABEL);
        e = uapi16_error_free(e);
        check(!none && !report);

        /* A writer that takes nothing more says that, and a finish again
         * needs no descriptor. */
        check_ended(uapi16_manifest_writer_add_object(finished, file, &e), &e);
        check_eq(uapi16_manifest_writer_finish(finished, &report, &e), 0);
        check(report && !e);
        report = uapi16_manifest_report_free(report);

        /* None of that gave a descriptor back, and none closed one of the
         * caller. */
        check_eq(dup(fd), -1);
        check_eq(errno, EMFILE);
        check_open(out);
        check_open(fd);
        check_open(manifest);
        check_open(written);

        while (n > 0)
                check_eq(close(taken[--n]), 0);
        check_eq(setrlimit(RLIMIT_NOFILE, &limit), 0);
}

/* Reads a pipe to its end, slowly, so that whoever writes to it waits. */
struct reader {
        int fd;
        char *data;
        size_t size;
};

static void *read_slowly(void *argument) {
        struct reader *reader = argument;
        struct timespec pause = { .tv_nsec = 20 * 1000 * 1000 };
        size_t room = 0;
        sigset_t all;

        /* The signals of the test are for the thread that writes. */
        sigfillset(&all);
        check_eq(pthread_sigmask(SIG_BLOCK, &all, NULL), 0);
        for (;;) {
                ssize_t n;

                if (reader->size == room) {
                        room = room ? room * 2 : 4096;
                        reader->data = realloc(reader->data, room);
                        check(reader->data);
                }
                nanosleep(&pause, NULL);
                n = read(reader->fd, reader->data + reader->size, room - reader->size);
                check(n >= 0);
                if (n == 0)
                        return NULL;
                reader->size += (size_t) n;
        }
}

/* Writes data to a pipe and closes it, slowly, so that whoever reads from
 * it waits. */
struct feeder {
        int fd;
        const char *data;
        size_t size;
};

static void *feed_slowly(void *argument) {
        struct feeder *feeder = argument;
        struct timespec pause = { .tv_nsec = 20 * 1000 * 1000 };
        size_t done = 0;
        sigset_t all;

        /* The signals of the test are for the thread that reads. */
        sigfillset(&all);
        check_eq(pthread_sigmask(SIG_BLOCK, &all, NULL), 0);
        while (done < feeder->size) {
                size_t piece = feeder->size - done < 16384 ? feeder->size - done : 16384;
                ssize_t n;

                nanosleep(&pause, NULL);
                n = write(feeder->fd, feeder->data + done, piece);
                check(n > 0);
                done += (size_t) n;
        }
        check_eq(close(feeder->fd), 0);
        return NULL;
}

static volatile sig_atomic_t alarms;

static void count_alarm(int signal) {
        (void) signal;
        alarms++;
}

/* The options of a child that a signal kills, where a tool that looks for
 * leaks finds them then. */
static uapi16_manifest_options *volatile killed;

/* What the process does with its signals: the handler of each, and which
 * of them it blocks. */
struct signals {
        struct sigaction actions[NSIG];
        sigset_t mask;
};

static void save_signals(struct signals *signals) {
        memset(signals, 0, sizeof(*signals));
        for (int i = 1; i < NSIG; i++)
                check(sigaction(i, NULL, &signals->actions[i]) == 0 || errno == EINVAL);
        check_eq(pthread_sigmask(SIG_SETMASK, NULL, &signals->mask), 0);
}

/* Checks that the process does with its signals what it did at `before`. */
static void check_signals(const struct signals *before) {
        struct sigaction after;
        sigset_t mask;

        for (int i = 1; i < NSIG; i++) {
                if (sigaction(i, NULL, &after) < 0)
                        continue;
                check(after.sa_handler == before->actions[i].sa_handler);
                check_eq(after.sa_flags, before->actions[i].sa_flags);
        }
        check_eq(pthread_sigmask(SIG_SETMASK, NULL, &mask), 0);
        for (int i = 1; i < NSIG; i++)
                check_eq(sigismember(&mask, i), sigismember(&before->mask, i));
}

/* Unblocks `signal` for this thread. A process can be started with a signal
 * blocked, and has it blocked in every thread and child then. Stores the
 * mask of before in `ret_old`, unless that is NULL. */
static void unblock_signal(int signal, sigset_t *ret_old) {
        sigset_t set;

        check_eq(sigemptyset(&set), 0);
        check_eq(sigaddset(&set, signal), 0);
        check_eq(pthread_sigmask(SIG_UNBLOCK, &set, ret_old), 0);
}

static void test_signals(void) {
        _cleanup_(closep) int tree = make_dir(tmp_fd, "signals"), manifest = scratch_file();
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *report = NULL;
        _cleanup_(uapi16_reader_freep) uapi16_reader *source = NULL, *piped = NULL;
        _cleanup_(uapi16_writer_freep) uapi16_writer *copy = NULL, *broken = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        _cleanup_(freep) char *expected = NULL;
        struct sigaction old_alarm, old_pipe;
        struct sigaction count = { .sa_handler = count_alarm }, ignore = { .sa_handler = SIG_IGN };
        struct sigaction by_default = { .sa_handler = SIG_DFL };
        struct itimerval often = { { 0, 1000 }, { 0, 1000 } }, never = { { 0, 0 }, { 0, 0 } };
        struct reader reader = { .fd = -1 };
        struct feeder feeder = { .fd = -1 };
        struct signals before, during;
        sigset_t old_mask;
        size_t expected_size, files = 0;
        pthread_t thread;
        int pipe_fds[2], status, r;
        sig_atomic_t counted;
        char name[32];
        pid_t pid;

        /* A manifest that is larger than a pipe has room for. */
        for (int i = 0; i < 2000; i++) {
                snprintf(name, sizeof(name), "file-%04d", i);
                make_file(tree, name, "data");
        }

        /* The library leaves the handlers and the mask of the signals as
         * they are: here, and in everything below, where it is looked at
         * while the test has a handler of its own. */
        save_signals(&before);
        expected = manifest_of(o, tree, UAPI16_ADD_NONE, &expected_size);
        check(expected_size > 128 * 1024);
        check_eq(create_manifest(o, tmp_fd, "signals.manifest", tree, UAPI16_ADD_NONE, &report, &e), 0);
        report = uapi16_manifest_report_free(report);
        check_signals(&before);
        check_eq(write(manifest, expected, expected_size), (ssize_t) expected_size);

        /* SIGPIPE is what it is for write(2): a pipe that nobody reads
         * kills a process that has the signal at its default. The default
         * is what the test can check, so each child sets it first and
         * unblocks the signal: the test can be started with the signal
         * ignored, as a runner of CI starts it, or blocked, and a child
         * has it so too then. This comes before the first thread of the
         * test, so that the child has nothing of a thread that a tool
         * could take for a leak. */
        check_eq(pipe2(pipe_fds, O_CLOEXEC), 0);
        check_eq(close(pipe_fds[0]), 0);
        fflush(NULL);
        pid = fork();
        check(pid >= 0);
        if (pid == 0) {
                check_eq(sigaction(SIGPIPE, &by_default, NULL), 0);
                unblock_signal(SIGPIPE, NULL);
                killed = make_options();
                /* The signal ends the child in the call, so nothing is made
                 * of what the call returns. */
                (void) write_manifest(killed, pipe_fds[1], tree, UAPI16_ADD_NONE, &report, NULL);
                _exit(EXIT_SUCCESS);
        }
        check_eq(waitpid(pid, &status, 0), pid);
        check(WIFSIGNALED(status));
        check_eq(WTERMSIG(status), SIGPIPE);
        fflush(NULL);
        pid = fork();
        check(pid >= 0);
        if (pid == 0) {
                check_eq(sigaction(SIGPIPE, &by_default, NULL), 0);
                unblock_signal(SIGPIPE, NULL);
                (void) new_and_begin(pipe_fds[1], NULL, NULL, NULL, &broken, NULL);
                _exit(EXIT_SUCCESS);
        }
        check_eq(waitpid(pid, &status, 0), pid);
        check(WIFSIGNALED(status));
        check_eq(WTERMSIG(status), SIGPIPE);
        check_eq(close(pipe_fds[1]), 0);

        /* A signal that interrupts a system call does not fail the call:
         * the writes to a pipe that is full are made again. The alarms
         * have to arrive for that, so SIGALRM is unblocked for as long as
         * they are counted: the test can be started with it blocked. */
        unblock_signal(SIGALRM, &old_mask);
        check_eq(pipe2(pipe_fds, O_CLOEXEC), 0);
        reader.fd = pipe_fds[0];
        check_eq(pthread_create(&thread, NULL, read_slowly, &reader), 0);
        check_eq(sigaction(SIGALRM, &count, &old_alarm), 0);
        save_signals(&during);
        check_eq(setitimer(ITIMER_REAL, &often, NULL), 0);
        r = write_manifest(o, pipe_fds[1], tree, UAPI16_ADD_NONE, &report, &e);
        check_eq(setitimer(ITIMER_REAL, &never, NULL), 0);
        check_signals(&during);
        check_eq(sigaction(SIGALRM, &old_alarm, NULL), 0);
        check_eq(r, 0);
        check(alarms > 0);
        check_eq(close(pipe_fds[1]), 0);
        check_eq(pthread_join(thread, NULL), 0);
        check_eq(close(pipe_fds[0]), 0);
        check_same(reader.data, reader.size, expected, expected_size);
        free(reader.data);
        report = uapi16_manifest_report_free(report);

        /* So are those of a writer of records, which writes the manifest a
         * reader reads back to it, record by record. What comes out of the
         * pipe is the manifest. */
        check_eq(pipe2(pipe_fds, O_CLOEXEC), 0);
        reader = (struct reader) { .fd = pipe_fds[0] };
        source = open_reader(manifest);
        counted = alarms;
        check_eq(pthread_create(&thread, NULL, read_slowly, &reader), 0);
        check_eq(sigaction(SIGALRM, &count, &old_alarm), 0);
        save_signals(&during);
        check_eq(setitimer(ITIMER_REAL, &often, NULL), 0);
        r = new_and_begin(pipe_fds[1], root_of(source), NULL, NULL, &copy, &e);
        while (r == 0) {
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *file = NULL;

                if (uapi16_reader_next(source, &file, &e) != UAPI16_READ_FILE)
                        break;
                r = uapi16_writer_write_file(copy, file, &e);
                files++;
        }
        if (r == 0)
                r = uapi16_writer_finish(copy, &e);
        check_eq(setitimer(ITIMER_REAL, &never, NULL), 0);
        check_signals(&during);
        check_eq(sigaction(SIGALRM, &old_alarm, NULL), 0);
        check_eq(r, 0);
        check_eq(files, 2000);
        check(!e);
        check(alarms > counted);
        copy = uapi16_writer_free(copy);
        check_eq(close(pipe_fds[1]), 0);
        check_eq(pthread_join(thread, NULL), 0);
        check_eq(close(pipe_fds[0]), 0);
        check_same(reader.data, reader.size, expected, expected_size);
        free(reader.data);
        source = uapi16_reader_free(source);

        /* And the reads of a reader from a pipe that has nothing yet. */
        check_eq(pipe2(pipe_fds, O_CLOEXEC), 0);
        feeder = (struct feeder) { .fd = pipe_fds[1], .data = expected, .size = expected_size };
        counted = alarms;
        files = 0;
        check_eq(pthread_create(&thread, NULL, feed_slowly, &feeder), 0);
        check_eq(sigaction(SIGALRM, &count, &old_alarm), 0);
        save_signals(&during);
        check_eq(setitimer(ITIMER_REAL, &often, NULL), 0);
        r = uapi16_reader_open(pipe_fds[0], &piped, &e);
        while (r >= 0) {
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *file = NULL;

                r = uapi16_reader_next(piped, &file, &e);
                if (r == UAPI16_READ_ROOT)
                        continue;
                if (r != UAPI16_READ_FILE)
                        break;
                files++;
        }
        check_eq(setitimer(ITIMER_REAL, &never, NULL), 0);
        check_signals(&during);
        check_eq(sigaction(SIGALRM, &old_alarm, NULL), 0);
        check_eq(r, UAPI16_READ_END);
        check_eq(files, 2000);
        check(alarms > counted);
        check_eq(pthread_join(thread, NULL), 0);
        piped = uapi16_reader_free(piped);
        check_eq(close(pipe_fds[0]), 0);
        check(!e);
        check_eq(pthread_sigmask(SIG_SETMASK, &old_mask, NULL), 0);

        /* In a process that ignores the signal, a pipe that nobody reads
         * fails with EPIPE. */
        check_eq(pipe2(pipe_fds, O_CLOEXEC), 0);
        check_eq(close(pipe_fds[0]), 0);
        check_eq(sigaction(SIGPIPE, &ignore, &old_pipe), 0);
        save_signals(&during);
        r = write_manifest(o, pipe_fds[1], tree, UAPI16_ADD_NONE, &report, &e);
        check_error(r, e, UAPI16_ERROR_IO, EPIPE, NULL, 0);
        e = uapi16_error_free(e);
        r = new_and_begin(pipe_fds[1], NULL, NULL, NULL, &broken, &e);
        check_signals(&during);
        check_eq(sigaction(SIGPIPE, &old_pipe, NULL), 0);
        check_error(r, e, UAPI16_ERROR_IO, EPIPE, NULL, CHECK_RECORD);
        check(!report && !broken);
        check_eq(close(pipe_fds[1]), 0);
}

/* How many file objects the manifest has that the reader of test_fork()
 * reads: more than a reader has read of a manifest when it hands out its
 * first file object. */
#define MANY_OBJECTS 6000

/* What the parent of test_fork() has when it forks: an object of every
 * kind, and those that take nothing more. */
struct forked {
        /* Options, and options with a feature of partitions. */
        uapi16_manifest_options *o, *for_partitions;
        uapi16_manifest_writer *created, *opened, *finished;
        const uapi16_manifest_report *report;
        const uapi16_error *error;
        /* A file object with every field, one with none but its data, a
         * root, a symbolic link and one with its data at a URL. */
        uapi16_file_object *file, *hello, *root, *link, *fetched;
        /* A reader that hands out file objects, the root it handed out, a
         * reader that hands out signature objects, and one that is fed. */
        uapi16_reader *reader, *signing, *fed;
        const uapi16_file_object *reader_root;
        uapi16_writer *records, *finished_records;
        uapi16_signature_object *signature;
        /* A contents object with every field. */
        uapi16_contents_object *contents;
        uapi16_sha256_context *sha, *finished_sha;
        /* The descriptors the objects have on loan: the tree and the
         * directory of the new file, and those of the writer that was
         * opened, of the writer of records and of the two readers. */
        int tree, out, opened_fd, records_fd, manifest_fd, signing_fd;
};

/* What a child can do with the objects of its parent: nothing but read
 * what can't fail, and free. */
static void check_child(const struct forked *p) {
        static const char *const pkcs7[] = { "pkcs7" };
        static const uapi16_uuid_t uuid = { .bytes = { 1 } };
        static const uapi16_http_header_t accept = { .name = "Accept", .value = "*/*" };
        static const uapi16_http_header_t no_name = { .name = NULL, .value = "*/*" };
        _cleanup_(closep) int fd = scratch_file(), written = scratch_file();
        _cleanup_(closep) int manifest =
                manifest_file(ROOT FILE_OBJECT("mine") SIGNATURE_OBJECT("pkcs7") TRAILER);
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *mine = make_options();
        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *none = NULL, *writer = NULL;
        _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *no_report = NULL;
        _cleanup_(uapi16_reader_freep) uapi16_reader *no_reader = NULL, *reader = NULL;
        _cleanup_(uapi16_writer_freep) uapi16_writer *no_records = NULL, *records = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *no_object = NULL, *object = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *own = NULL;
        _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *no_signature = NULL, *signature = NULL;
        _cleanup_(uapi16_contents_object_freep) uapi16_contents_object *no_contents = NULL, *contents = NULL;
        _cleanup_(uapi16_sha256_context_freep) uapi16_sha256_context *sha = NULL;
        uapi16_sha256_digest_t hash = { .bytes = { 0 } };
        uapi16_uuid_t read_uuid = { .bytes = { 0 } };
        features_t features = FEATURES(UAPI16_FEATURE_MTIME);
        uint64_t number = 77;
        uapi16_inode_token_t token = 77;
        uint32_t small = 77;
        uapi16_flags_t flags = FLAGS(77, 77);
        size_t count = 77, size = 77, taken = 77, begun;
        uapi16_file_object *theirs = p->hello;
        uapi16_signature_object *their_signature = p->signature;
        uapi16_contents_object *their_contents = p->contents, *list[3] = { NULL };
        const uapi16_contents_object *lent = NULL;
        const char *name = NULL, *text = NULL;
        const uapi16_file_object *root = NULL;
        /* The verifier ops of a later header, which set a field this
         * library doesn't know. */
        struct {
                uapi16_verifier_ops_t ops;
                const void *later;
        } later = { .ops = judge_ops, .later = &later };
        uapi16_read_only_t read_only = 77;
        uapi16_order_t order = 77;
        uapi16_complete_t complete = 77;
        uapi16_validity_t validity = 77;
        const void *value = NULL;
        uapi16_source_t source;
        uapi16_http_header_t field;
        uapi16_extension_t extension = { NULL, NULL };
        size_t cursor = 0;
        uapi16_error *e = NULL;
        int r;

        /* A call is checked for what it is given first. One that is not
         * valid fails for that here as it does in the parent. */
        check_misuse(uapi16_manifest_writer_add_object(NULL, p->hello, &e), &e, EINVAL);
        check_misuse(uapi16_manifest_writer_add_object(p->created, NULL, &e), &e, EINVAL);
        check_misuse(uapi16_manifest_writer_create_at(p->o, p->out, "", &none, &e), &e, EINVAL);
        check_misuse(uapi16_manifest_writer_create_at(p->o, p->out, "child", NULL, &e), &e, EINVAL);
        check_misuse(uapi16_manifest_writer_create_at(p->o, -1, "child", &none, &e), &e, EBADF);
        check_misuse(uapi16_manifest_writer_open(p->o, -1, &none, &e), &e, EBADF);
        check_misuse(uapi16_manifest_writer_add_tree(p->created, -1, UAPI16_ADD_NONE, &e), &e, EBADF);
        /* A flag of a later library is what the call is given as well. */
        check_misuse(uapi16_manifest_writer_add_tree(p->opened, p->tree, UINT64_C(1) << 40, &e), &e,
                     EOPNOTSUPP);
        /* So is a feature of a later library, which fails after a number
         * that is no feature at all. */
        check_eq(uapi16_manifest_options_set_features(p->o, (uapi16_feature_t[]) { 128 }, 1), -EOPNOTSUPP);
        check_eq(uapi16_file_object_set_features(p->root, (uapi16_feature_t[]) { 128 }, 1), -EOPNOTSUPP);
        check_eq(uapi16_manifest_options_add_feature(p->o, NO_FEATURE), -EOPNOTSUPP);
        check_eq(uapi16_manifest_options_set_complete(p->o, 3), -EOPNOTSUPP);
        check_eq(uapi16_file_object_add_feature(p->root, NO_FEATURE), -EOPNOTSUPP);
        check_eq(uapi16_manifest_options_set_features(p->o, (uapi16_feature_t[]) { NO_FEATURE, 0 }, 2), -EINVAL);
        check_eq(uapi16_file_object_set_features(p->root, (uapi16_feature_t[]) { NO_FEATURE, 0 }, 2), -EINVAL);
        check_eq(uapi16_manifest_options_remove_feature(p->o, UAPI16_FEATURE_NONE), -EINVAL);
        check_eq(uapi16_file_object_remove_feature(p->root, UAPI16_FEATURE_NONE), -EINVAL);
        /* A list that keeps a feature of a later library is a valid one, as
         * the object has no fields of it, and fails for the process. */
        check_eq(retain_features(p->file, FEATURES(NO_FEATURE)), -ECHILD);
        check_eq(uapi16_file_object_retain_features(p->file, (uapi16_feature_t[]) { NO_FEATURE, 0 }, 2), -EINVAL);
        check_eq(uapi16_file_object_set_order(p->root, 2), -EOPNOTSUPP);
        check_eq(uapi16_file_object_order(p->root, NULL), -EINVAL);
        check_eq(uapi16_file_object_set_complete(p->root, 3), -EOPNOTSUPP);
        check_eq(uapi16_file_object_complete(p->root, NULL), -EINVAL);
        check_eq(uapi16_manifest_options_set_sync(NULL, true), -EINVAL);
        check_misuse(uapi16_reader_open(-1, &no_reader, &e), &e, EBADF);
        check_misuse(uapi16_reader_next(p->reader, NULL, &e), &e, EINVAL);
        check_misuse(uapi16_reader_next_signature(p->signing, NULL, &e), &e, EINVAL);
        check_misuse(new_and_begin(-1, p->root, NULL, NULL, &no_records, &e), &e, EBADF);
        check_misuse(new_and_begin(fd, p->hello, NULL, NULL, &no_records, &e), &e, EINVAL);
        check_misuse(uapi16_writer_write_file(p->records, NULL, &e), &e, EINVAL);
        check_misuse(uapi16_writer_write_signature(p->records, NULL, &e), &e, EINVAL);
        check_misuse(uapi16_writer_finish(NULL, &e), &e, EINVAL);
        check_eq(uapi16_signature_object_set_key(NULL, "k", 1), -EINVAL);
        check_eq(uapi16_signature_object_set_mechanism(p->signature, NULL), -EINVAL);
        check_eq(uapi16_signature_object_set_mechanism(p->signature, "\xff"), -EINVAL);
        check_eq(uapi16_file_object_set_type(p->file, 0), -EINVAL);
        check_eq(uapi16_file_object_set_read_only(p->file, 3), -EINVAL);
        check_eq(uapi16_file_object_set_sha256(NULL, &hash), -EINVAL);
        check_eq(uapi16_file_object_set_user_name(p->file, "\xff"), -EINVAL);
        check_eq(uapi16_file_object_add_user_xattr(p->file, NULL, "v", 1), -EINVAL);
        check_eq(uapi16_file_object_add_user_xattr(p->file, "k", NULL, 1), -EINVAL);
        check_eq(uapi16_file_object_mode(p->file, NULL), -EINVAL);
        check_eq(uapi16_file_object_set_name(p->file, "a//b", NULL), -EINVAL);
        check_eq(uapi16_file_object_add_contents_object(p->file, NULL), -EINVAL);
        check_eq(uapi16_file_object_add_contents_object(p->file, &no_contents), -EINVAL);
        check_eq(uapi16_file_object_contents(p->file, NULL), -EINVAL);
        check_eq(uapi16_file_object_contents_object(p->file, 1, &lent), -EINVAL);
        check_eq(uapi16_file_object_contents_object(p->file, 0, NULL), -EINVAL);
        check_eq(uapi16_contents_object_set_file(p->contents, "a//b", NULL), -EINVAL);
        check_eq(uapi16_contents_object_set_url(p->contents, "https://\xff"), -EINVAL);
        check_eq(uapi16_contents_object_set_literal(NULL, "x", 1), -EINVAL);
        check_eq(uapi16_contents_object_set_encoding(p->contents, "\xff"), -EINVAL);
        check_eq(uapi16_contents_object_original_size(p->contents, NULL), -EINVAL);
        check_eq(uapi16_contents_object_add_http_header(p->contents, "Accept", NULL), -EINVAL);
        check_eq(http_header_of(p->contents, 1, &name, &text), -EINVAL);
        check_eq(uapi16_file_object_add_extension(p->file, "xa", "1", NULL), -EINVAL);
        check_eq(uapi16_file_object_add_extension(p->file, "xA", NULL, NULL), -EINVAL);
        check_eq(uapi16_file_object_extension(p->file, 1, &extension), -EINVAL);
        check_eq(uapi16_file_object_extension_value(p->file, "\xff", &text), -EINVAL);
        check_eq(uapi16_contents_object_add_extension(p->contents, "xA", "null", NULL), -EINVAL);
        check_eq(uapi16_contents_object_extension(p->contents, 1, &extension), -EINVAL);
        check_eq(uapi16_signature_object_add_extension(p->signature, "xA", "[1,]", NULL), -EINVAL);
        check_eq(uapi16_signature_object_extension_value(p->signature, NULL, &text), -EINVAL);
        check(!no_contents && !lent && !name && !text && !extension.name);
        check_eq(uapi16_sha256_context_update(p->sha, NULL, 1), -EINVAL);
        check_eq(uapi16_sha256_context_finish(p->sha, NULL), -EINVAL);
        check_eq(uapi16_error_record_number(p->error, NULL), -EINVAL);

        /* So does one whose `reterr` points to something, here to the
         * error of the parent, which stays where it is. */
        e = (uapi16_error *) p->error;
        check_eq(uapi16_manifest_writer_add_object(p->created, p->hello, &e), -EINVAL);
        check_eq(uapi16_manifest_writer_finish(p->finished, &no_report, &e), -EINVAL);
        check_eq(uapi16_manifest_writer_create_at(p->o, p->out, "child", &none, &e), -EINVAL);
        check_eq(uapi16_manifest_writer_open(p->for_partitions, fd, &none, &e), -EINVAL);
        check_eq(uapi16_manifest_writer_add_tree(p->created, p->tree, UAPI16_ADD_NONE, &e), -EINVAL);
        check_eq(uapi16_reader_next(p->reader, &no_object, &e), -EINVAL);
        check_eq(uapi16_writer_write_file(p->records, p->hello, &e), -EINVAL);
        check_eq(uapi16_file_object_set_name(p->file, "other", &e), -EINVAL);
        check(e == p->error);
        e = NULL;

        /* NULL is valid for a setter, which takes its field away with it,
         * so the call fails for the process. */
        check_eq(uapi16_file_object_set_sha256(p->file, NULL), -ECHILD);
        check_eq(uapi16_file_object_set_user_name(p->file, NULL), -ECHILD);
        check_eq(uapi16_contents_object_set_url(p->contents, NULL), -ECHILD);
        check_eq(uapi16_contents_object_set_literal(p->contents, NULL, 1), -ECHILD);
        check_eq(uapi16_file_object_set_features(p->root, NULL, 1), -ECHILD);
        check_eq(uapi16_file_object_set_order(p->root, UAPI16_ORDER_NONE), -ECHILD);
        check_eq(uapi16_file_object_set_complete(p->root, UAPI16_COMPLETE_YES), -ECHILD);

        /* Then for the process: options fail for it, however they are
         * used, and so does the root of a writer of records. A feature
         * that is off anyway is turned off only in the parent as well. */
        check_eq(set_features(p->o, FEATURES(DEFAULT_FEATURES)), -ECHILD);
        check_eq(set_features(p->o, features_none()), -ECHILD);
        check_eq(uapi16_manifest_options_set_features(p->o, NULL, 0), -ECHILD);
        check_eq(uapi16_manifest_options_add_feature(p->o, UAPI16_FEATURE_MTIME), -ECHILD);
        check_eq(uapi16_manifest_options_remove_feature(p->o, UAPI16_FEATURE_MODE), -ECHILD);
        check_eq(uapi16_manifest_options_remove_feature(p->o, NO_FEATURE), -ECHILD);
        check_eq(uapi16_manifest_options_set_sync(p->o, true), -ECHILD);
        check_eq(uapi16_manifest_options_set_complete(p->o, UAPI16_COMPLETE_NO), -ECHILD);
        check_misuse(uapi16_manifest_writer_create_at(p->o, p->out, "child", &none, &e), &e, ECHILD);
        check_misuse(uapi16_manifest_writer_open(p->o, fd, &none, &e), &e, ECHILD);
        check_misuse(new_and_begin(fd, p->root, NULL, NULL, &no_records, &e), &e, ECHILD);
        check_misuse(new_and_begin(fd, p->reader_root, NULL, NULL, &no_records, &e), &e, ECHILD);

        /* The features of the options are looked at after the process as
         * well: options with a feature of partitions fail for the process
         * here, and say nothing of the feature. */
        r = uapi16_manifest_writer_create_at(p->for_partitions, p->out, "child", &none, &e);
        check_misuse(r, &e, ECHILD);
        check_misuse(uapi16_manifest_writer_open(p->for_partitions, fd, &none, &e), &e, ECHILD);
        check(!none && !no_report && !no_records);

        /* A writer fails for the process, and only then for what it is:
         * one that takes nothing more fails for the process here. */
        check_misuse(uapi16_manifest_writer_add_object(p->created, p->hello, &e), &e, ECHILD);
        check_misuse(uapi16_manifest_writer_finish(p->created, &no_report, &e), &e, ECHILD);
        check_misuse(uapi16_manifest_writer_finish_unsigned(p->created, &no_report, &e), &e, ECHILD);
        check_misuse(uapi16_manifest_writer_add_object(p->opened, p->hello, &e), &e, ECHILD);
        check_misuse(uapi16_manifest_writer_finish(p->opened, &no_report, &e), &e, ECHILD);
        check_misuse(uapi16_manifest_writer_add_object(p->finished, p->hello, &e), &e, ECHILD);
        check_misuse(uapi16_manifest_writer_finish(p->finished, &no_report, &e), &e, ECHILD);
        check_misuse(uapi16_manifest_writer_finish_unsigned(p->finished, &no_report, &e), &e, ECHILD);
        check_misuse(uapi16_manifest_writer_add_tree(p->created, p->tree, UAPI16_ADD_NONE, &e), &e, ECHILD);
        check_misuse(uapi16_manifest_writer_add_tree(p->finished, p->tree, UAPI16_ADD_NONE, &e), &e, ECHILD);
        check_misuse(uapi16_manifest_writer_finish_signed_part(p->opened, &no_report, &e), &e, ECHILD);
        check_eq(uapi16_manifest_writer_set_signed_part_fn(p->opened, keep_piece, NULL), -ECHILD);
        check_misuse(uapi16_manifest_writer_finish_signed_part(p->finished, &no_report, &e), &e, ECHILD);
        check_misuse(uapi16_manifest_writer_add_signature(p->opened, p->signature, &e), &e, ECHILD);
        check_eq(uapi16_manifest_writer_add_object(p->created, p->hello, NULL), -ECHILD);
        check(!no_report);

        /* A reader reads nothing here, whatever comes next in its
         * manifest: a file object, a signature object, or a call that is
         * too early for one. */
        check_misuse(uapi16_file_object_check_validity(p->reader_root, 0, &e), &e, ECHILD);
        check_misuse(uapi16_reader_next(p->reader, &no_object, &e), &e, ECHILD);
        check_misuse(uapi16_reader_next(p->signing, &no_object, &e), &e, ECHILD);
        check_misuse(uapi16_reader_next_signature(p->signing, &no_signature, &e), &e, ECHILD);
        check_misuse(uapi16_reader_next_signature(p->reader, &no_signature, &e), &e, ECHILD);
        check(!no_object && !no_signature);
        /* Nor does a fed reader take anything. */
        check_misuse(uapi16_reader_feed(p->fed, RS, 1, &taken, &e), &e, ECHILD);
        check_eq(taken, 77);
        check_eq(uapi16_reader_feed_end(p->fed), -ECHILD);

        /* A writer of records writes nothing here. */
        check_misuse(uapi16_writer_write_file(p->records, p->hello, &e), &e, ECHILD);
        check_misuse(uapi16_writer_write_signature(p->records, p->signature, &e), &e, ECHILD);
        check_misuse(uapi16_writer_begin(p->records, NULL, &e), &e, ECHILD);
        check_misuse(uapi16_writer_begin(p->records, p->hello, &e), &e, EINVAL);
        check_misuse(uapi16_writer_begin_signatures(p->records, &e), &e, ECHILD);
        check_misuse(uapi16_writer_finish(p->records, &e), &e, ECHILD);
        check_misuse(uapi16_writer_finish_unsigned(p->records, &e), &e, ECHILD);
        check_misuse(uapi16_writer_write_file(p->finished_records, p->hello, &e), &e, ECHILD);
        check_misuse(uapi16_writer_write_signature(p->finished_records, p->signature, &e), &e, ECHILD);
        check_misuse(uapi16_writer_finish(p->finished_records, &e), &e, ECHILD);
        check_misuse(uapi16_writer_finish_unsigned(p->finished_records, &e), &e, ECHILD);

        /* A signature object is not changed here, and its extension fields
         * are not read. A list that is not valid fails for that first. */
        check_eq(uapi16_signature_object_set_key(p->signature, "other", 5), -ECHILD);
        check_eq(uapi16_signature_object_set_key(p->signature, NULL, 0), -ECHILD);
        check_eq(uapi16_signature_object_set_mechanism(p->signature, "pkcs7"), -ECHILD);
        check_eq(uapi16_signature_object_set_data(p->signature, "data", 4), -ECHILD);
        check_eq(uapi16_signature_object_set_data(p->signature, NULL, 0), -ECHILD);
        check_eq(uapi16_signature_object_set_extensions(p->signature, NULL, 0, NULL), -ECHILD);
        check_eq(uapi16_signature_object_set_extensions(p->signature, &(uapi16_extension_t) { .name = "xA" }, 1, NULL),
                 -EINVAL);
        check_eq(uapi16_signature_object_add_extension(p->signature, "xB", "2", NULL), -ECHILD);
        check_eq(uapi16_signature_object_extensions(p->signature, &count), -ECHILD);
        check_eq(uapi16_signature_object_extension(p->signature, 0, &extension), -ECHILD);
        check_eq(uapi16_signature_object_extension_value(p->signature, "xA", &text), -ECHILD);
        check(count == 77 && !extension.name && !text);

        /* A file object is neither changed nor read here by a function
         * that can fail, and such a getter stores nothing. */
        check_misuse(uapi16_file_object_set_name(p->file, "other", &e), &e, ECHILD);
        check_eq(uapi16_file_object_set_type(p->file, S_IFDIR), -ECHILD);
        check_eq(uapi16_file_object_set_mode(p->file, 0600), -ECHILD);
        check_eq(uapi16_file_object_mode(p->file, &small), -ECHILD);
        check_eq(uapi16_file_object_set_uid(p->file, 9), -ECHILD);
        check_eq(uapi16_file_object_uid(p->file, &small), -ECHILD);
        check_eq(uapi16_file_object_set_gid(p->file, 9), -ECHILD);
        check_eq(uapi16_file_object_gid(p->file, &small), -ECHILD);
        check_eq(uapi16_file_object_set_user_name(p->file, "other"), -ECHILD);
        check_eq(uapi16_file_object_set_group_name(p->file, "other"), -ECHILD);
        check_eq(uapi16_file_object_set_mtime_nsec(p->file, 9), -ECHILD);
        check_eq(uapi16_file_object_mtime_nsec(p->file, &number), -ECHILD);
        check_eq(uapi16_file_object_set_size(p->file, 9), -ECHILD);
        check_eq(uapi16_file_object_size(p->file, &number), -ECHILD);
        check_eq(uapi16_file_object_set_sha256(p->file, &hash), -ECHILD);
        check_eq(uapi16_file_object_sha256(p->file, &hash), -ECHILD);
        check_eq(uapi16_file_object_set_major(p->file, 9), -ECHILD);
        check_eq(uapi16_file_object_major(p->file, &number), -ECHILD);
        check_eq(uapi16_file_object_set_minor(p->file, 9), -ECHILD);
        check_eq(uapi16_file_object_minor(p->file, &number), -ECHILD);
        check_eq(uapi16_file_object_set_inode_token(p->file, 9), -ECHILD);
        check_eq(uapi16_file_object_inode_token(p->file, &token), -ECHILD);
        check_eq(uapi16_file_object_contents(p->file, &count), -ECHILD);
        check_eq(uapi16_file_object_contents_object(p->file, 0, &lent), -ECHILD);
        check(!lent);
        check_eq(uapi16_file_object_set_user_xattrs(p->file, no_xattrs, 0), -ECHILD);
        check_eq(uapi16_file_object_set_user_xattrs(p->file, NULL, 0), -ECHILD);
        /* A list that is not valid fails for that first. */
        check_eq(uapi16_file_object_set_user_xattrs(p->file, &(uapi16_xattr_t) { .name = NULL }, 1), -EINVAL);
        check_eq(uapi16_file_object_add_user_xattr(p->file, "other", "v", 1), -ECHILD);
        check_eq(uapi16_file_object_user_xattrs(p->file, &count), -ECHILD);
        check_eq(user_xattr_of(p->file, 0, &name, &value, &size), -ECHILD);
        check_eq(uapi16_file_object_set_extensions(p->file, NULL, 0, NULL), -ECHILD);
        /* A list that is not valid fails for that first. */
        check_eq(uapi16_file_object_set_extensions(p->file, &(uapi16_extension_t) { "xa", "1" }, 1, NULL), -EINVAL);
        check_eq(uapi16_file_object_add_extension(p->file, "xB", "2", NULL), -ECHILD);
        check_eq(uapi16_file_object_extensions(p->file, &count), -ECHILD);
        check_eq(uapi16_file_object_extension(p->file, 0, &extension), -ECHILD);
        check_eq(uapi16_file_object_extension_value(p->file, "xA", &text), -ECHILD);
        check(!extension.name && !text);
        check_eq(uapi16_file_object_set_read_only(p->file, UAPI16_READ_ONLY_YES), -ECHILD);
        check_eq(uapi16_file_object_set_inode_flags(p->file, FLAGS(0, 0)), -ECHILD);
        /* A flag of a later library fails for that first, and a bit that
         * is never valid as well. */
        check_eq(uapi16_file_object_set_inode_flags(p->file, FLAGS(SYNC_FL, 0)), -EOPNOTSUPP);
        check_eq(uapi16_file_object_set_inode_flags(p->file, FLAGS(UINT64_C(1) << 32, 0)), -EINVAL);
        check_eq(uapi16_file_object_inode_flags(p->file, &flags), -ECHILD);
        check_eq(uapi16_file_object_set_dos_attributes(p->file, FLAGS(0, 0)), -ECHILD);
        check_eq(uapi16_file_object_set_dos_attributes(p->file, FLAGS(DOS_UNUSED, 0)), -EOPNOTSUPP);
        check_eq(uapi16_file_object_set_dos_attributes(p->file, FLAGS(DOS_DIRECTORY, 0)), -EINVAL);
        check_eq(uapi16_file_object_set_dos_attributes(p->file, FLAGS(DOS_READ_ONLY, 0)), -EINVAL);
        check_eq(uapi16_file_object_dos_attributes(p->file, &flags), -ECHILD);
        /* A regular file takes no target, and fails for that after it
         * fails for the process: its type is a field, which set_type()
         * changes. */
        check_eq(uapi16_file_object_set_symlink_target(p->file, "other", 5), -ECHILD);
        check_eq(uapi16_file_object_set_symlink_target(p->hello, "other", 5), -ECHILD);
        check_eq(uapi16_file_object_set_symlink_target(p->link, "other", 5), -ECHILD);
        check_eq(uapi16_file_object_set_symlink_target(p->link, NULL, 5), -ECHILD);
        check_eq(uapi16_file_object_symlink_target(p->link, &value, &size), -ECHILD);
        check_eq(uapi16_file_object_symlink_target(p->file, &value, &size), -ECHILD);
        /* The sources of an object of the parent are none here either, but
         * a call that is not valid fails for that first. */
        check_eq(uapi16_file_object_next_source(p->fetched, UAPI16_ACCEPT_URL, &cursor, &source, sizeof(source)),
                 -ECHILD);
        check_eq(uapi16_file_object_next_source(p->fetched, UAPI16_ACCEPT_URL, &cursor, &source, 1), -EINVAL);
        check_eq(uapi16_file_object_next_source(p->fetched, UINT64_C(1) << 63, &cursor, &source, sizeof(source)),
                 -EOPNOTSUPP);
        check_eq(uapi16_file_object_source_http_header(p->fetched, 0, 0, &field), -ECHILD);
        check_eq(uapi16_file_object_source_http_header(p->fetched, 0, 1, &field), -EINVAL);
        check_eq(cursor, 0);
        check_eq(uapi16_file_object_set_contents(p->file, NULL, 0), -ECHILD);
        /* A list that is not valid fails for that first. */
        check_eq(uapi16_file_object_set_contents(p->file, (uapi16_contents_object *[]) { NULL }, 1), -EINVAL);
        check_eq(uapi16_file_object_set_fs_label(p->file, "other"), -ECHILD);
        check_eq(uapi16_file_object_set_fs_uuid(p->file, &uuid), -ECHILD);
        check_eq(uapi16_file_object_fs_uuid(p->file, &read_uuid), -ECHILD);
        check_eq(uapi16_file_object_set_fat_serial(p->file, &(uint32_t) { 9 }), -ECHILD);
        check_eq(uapi16_file_object_fat_serial(p->file, &small), -ECHILD);
        check_eq(uapi16_file_object_set_gpt_label(p->file, "other"), -ECHILD);
        check_eq(uapi16_file_object_set_gpt_label(p->file, NULL), -ECHILD);
        check_eq(uapi16_file_object_set_gpt_label(p->file, "\xff"), -EINVAL);
        check_eq(uapi16_file_object_gpt_label(p->file, &name), -ECHILD);
        check_eq(uapi16_file_object_set_gpt_uuid(p->file, &uuid), -ECHILD);
        check_eq(uapi16_file_object_gpt_uuid(p->file, &read_uuid), -ECHILD);
        check_eq(uapi16_file_object_set_gpt_type_uuid(p->file, NULL), -ECHILD);
        check_eq(uapi16_file_object_gpt_type_uuid(p->file, &read_uuid), -ECHILD);
        check_eq(uapi16_file_object_set_gpt_flags(p->file, &number), -ECHILD);
        check_eq(uapi16_file_object_gpt_flags(p->file, &number), -ECHILD);
        check_eq(uapi16_file_object_set_gpt_named_flags(p->file, FLAGS(UAPI16_GPT_FLAG_NO_AUTO, 0)), -ECHILD);
        check_eq(uapi16_file_object_set_gpt_named_flags(p->file, FLAGS(UAPI16_GPT_FLAG_READ_ONLY, 0)), -EINVAL);
        check_eq(uapi16_file_object_set_gpt_named_flags(p->file, FLAGS(1, 0)), -EOPNOTSUPP);
        check_eq(uapi16_file_object_gpt_named_flags(p->file, &flags), -ECHILD);
        check_eq(uapi16_file_object_set_gpt_disk_uuid(p->file, &uuid), -ECHILD);
        check_eq(uapi16_file_object_gpt_disk_uuid(p->file, &read_uuid), -ECHILD);
        check_eq(set_root_features(p->root, features), -ECHILD);
        check_eq(uapi16_file_object_add_feature(p->root, UAPI16_FEATURE_MTIME), -ECHILD);
        check_eq(uapi16_file_object_remove_feature(p->root, UAPI16_FEATURE_MODE), -ECHILD);
        check_eq(uapi16_file_object_remove_feature(p->root, NO_FEATURE), -ECHILD);
        check_eq(uapi16_file_object_set_order(p->root, UAPI16_ORDER_CODEPOINT), -ECHILD);
        check_eq(uapi16_file_object_set_complete(p->root, UAPI16_COMPLETE_NO), -ECHILD);
        check_eq(uapi16_file_object_set_valid_since_usec(p->file, 1), -ECHILD);
        check_eq(uapi16_file_object_valid_since_usec(p->file, &number), -ECHILD);
        check_eq(uapi16_file_object_set_valid_until_usec(p->file, UAPI16_TIME_NONE), -ECHILD);
        check_eq(uapi16_file_object_valid_until_usec(p->file, &number), -ECHILD);
        check_eq(uapi16_file_object_set_validity(p->file, UAPI16_VALIDITY_GOOD), -ECHILD);
        check_eq(uapi16_file_object_set_validity(p->file, 2), -EOPNOTSUPP);
        check_eq(uapi16_file_object_validity(p->file, &validity), -ECHILD);
        check_eq(retain_features(p->file, features), -ECHILD);
        check_eq(uapi16_file_object_retain_features(p->file, NULL, 0), -ECHILD);
        check_misuse(uapi16_file_object_check_validity(p->file, 0, &e), &e, ECHILD);
        check_eq(retain_features(p->file, features_none()), -ECHILD);
        check_eq(retain_features(p->file, FEATURES(UAPI16_FEATURE_MODE)), -ECHILD);
        /* What can't fail answers as in the parent: the features a root
         * records, those an object has the fields of, and whether a file is
         * read-only for DOS, which the parent's is not. */
        check_recorded(p->root, FEATURES(DEFAULT_FEATURES));
        check_recorded(p->reader_root, FEATURES(DEFAULT_FEATURES));
        check(states(p->file, UAPI16_FEATURE_MODE) && states(p->file, UAPI16_FEATURE_FS_LABEL));
        check(!states(p->file, UAPI16_FEATURE_GPT_LABEL) && !states(p->file, NO_FEATURE));
        check(!uapi16_file_object_is_dos_read_only(p->file));
        check_eq(small, 77);
        check_eq(number, 77);
        check_eq(token, 77);
        check_eq(count, 77);
        check_eq(size, 77);
        check_eq(validity, 77);
        check(flags.stated == 77 && flags.set == 77 && !name && !value && hash.bytes[0] == 0 && read_uuid.bytes[0] == 0);

        /* Neither is a contents object. */
        check_misuse(uapi16_contents_object_set_file(p->contents, "other", &e), &e, ECHILD);
        check_eq(uapi16_contents_object_set_url(p->contents, "https://example.com/other"), -ECHILD);
        check_eq(uapi16_contents_object_set_literal(p->contents, "other", 5), -ECHILD);
        check_eq(uapi16_contents_object_set_encoding(p->contents, "zstd"), -ECHILD);
        check_eq(uapi16_contents_object_set_encoded_size(p->contents, 9), -ECHILD);
        check_eq(uapi16_contents_object_encoded_size(p->contents, &number), -ECHILD);
        check_eq(uapi16_contents_object_set_encoded_sha256(p->contents, &hash), -ECHILD);
        check_eq(uapi16_contents_object_encoded_sha256(p->contents, &hash), -ECHILD);
        check_eq(uapi16_contents_object_set_original_size(p->contents, 9), -ECHILD);
        check_eq(uapi16_contents_object_original_size(p->contents, &number), -ECHILD);
        check_eq(uapi16_contents_object_set_original_sha256(p->contents, &hash), -ECHILD);
        check_eq(uapi16_contents_object_original_sha256(p->contents, &hash), -ECHILD);
        check_eq(uapi16_contents_object_set_offset(p->contents, 9), -ECHILD);
        check_eq(uapi16_contents_object_offset(p->contents, &number), -ECHILD);
        check_misuse(uapi16_contents_object_set_file(p->contents, NULL, &e), &e, ECHILD);
        check_eq(uapi16_contents_object_set_encoding(p->contents, NULL), -ECHILD);
        check_eq(uapi16_contents_object_set_encoded_size(p->contents, UAPI16_SIZE_NONE), -ECHILD);
        check_eq(uapi16_contents_object_set_encoded_sha256(p->contents, NULL), -ECHILD);
        check_eq(uapi16_contents_object_set_http_headers(p->contents, NULL, 0), -ECHILD);
        check_eq(uapi16_contents_object_set_http_headers(p->contents, &accept, 1), -ECHILD);
        /* A list that is not valid fails for that first. */
        check_eq(uapi16_contents_object_set_http_headers(p->contents, &no_name, 1), -EINVAL);
        check_eq(uapi16_contents_object_add_http_header(p->contents, "Accept", "*/*"), -ECHILD);
        check_eq(uapi16_contents_object_http_headers(p->contents, &count), -ECHILD);
        check_eq(http_header_of(p->contents, 0, &name, &text), -ECHILD);
        check_eq(uapi16_contents_object_set_extensions(p->contents, NULL, 0, NULL), -ECHILD);
        check_eq(uapi16_contents_object_set_extensions(p->contents, &(uapi16_extension_t) { "xA", "null" }, 1, NULL),
                 -EINVAL);
        check_eq(uapi16_contents_object_add_extension(p->contents, "xB", "2", NULL), -ECHILD);
        check_eq(uapi16_contents_object_extensions(p->contents, &count), -ECHILD);
        check_eq(uapi16_contents_object_extension(p->contents, 0, &extension), -ECHILD);
        check_eq(uapi16_contents_object_extension_value(p->contents, "xA", &text), -ECHILD);
        check(number == 77 && count == 77 && !name && !text && hash.bytes[0] == 0 && !extension.name);

        /* One without a field fails for the process too, and not for the
         * field, and so does the root of a reader. */
        check_eq(uapi16_file_object_mode(p->hello, &small), -ECHILD);
        check_eq(uapi16_file_object_inode_token(p->hello, &token), -ECHILD);
        check_eq(uapi16_file_object_user_xattrs(p->hello, &count), -ECHILD);
        check_eq(uapi16_file_object_extensions(p->hello, &count), -ECHILD);
        check_eq(uapi16_file_object_extension_value(p->hello, "xA", &text), -ECHILD);
        check_eq(uapi16_file_object_extensions(p->reader_root, &count), -ECHILD);
        check_eq(uapi16_file_object_mode(p->reader_root, &small), -ECHILD);
        check_eq(uapi16_file_object_set_type(p->root, S_IFDIR), -ECHILD);

        /* A hash is not computed on. */
        check_eq(uapi16_sha256_context_update(p->sha, "lo", 2), -ECHILD);
        check_eq(uapi16_sha256_context_finish(p->sha, &hash), -ECHILD);
        check_eq(uapi16_sha256_context_update(p->finished_sha, "lo", 2), -ECHILD);
        check_eq(uapi16_sha256_context_finish(p->finished_sha, &hash), -ECHILD);
        check(number == 77 && token == 77 && hash.bytes[0] == 0);

        /* A getter fails for the process as well, before it looks for its
         * field, and stores nothing. */
        text = NULL;
        value = NULL;
        size = 77;
        small = 77;
        check_eq(uapi16_file_object_name(p->file, &text), -ECHILD);
        check_eq(uapi16_file_object_type(p->file, &small), -ECHILD);
        check_eq(uapi16_file_object_user_name(p->file, &text), -ECHILD);
        check_eq(uapi16_file_object_group_name(p->file, &text), -ECHILD);
        check_eq(uapi16_file_object_read_only(p->file, &read_only), -ECHILD);
        check_eq(uapi16_file_object_fs_label(p->file, &text), -ECHILD);
        check_eq(uapi16_file_object_name(p->reader_root, &text), -ECHILD);
        check_eq(uapi16_signature_object_mechanism(p->signature, &text), -ECHILD);
        check_eq(uapi16_signature_object_key(p->signature, &value, &size), -ECHILD);
        check_eq(uapi16_signature_object_data(p->signature, &value, &size), -ECHILD);
        check_eq(uapi16_contents_object_url(p->contents, &text), -ECHILD);
        check_eq(uapi16_contents_object_encoding(p->contents, &text), -ECHILD);
        check_eq(uapi16_contents_object_file(p->contents, &text), -ECHILD);
        check_eq(uapi16_contents_object_literal(p->contents, &value, &size), -ECHILD);
        check_eq(uapi16_reader_root(p->reader, &root), -ECHILD);
        /* So do the calls that configure a reader or a writer, also on one
         * that takes nothing more. */
        check_eq(uapi16_reader_set_max_signatures(p->reader, 1), -ECHILD);
        check_eq(uapi16_reader_set_max_signatures(p->fed, 1), -ECHILD);
        check_eq(uapi16_reader_set_signed_part_fn(p->fed, keep_piece, NULL), -ECHILD);
        check_eq(uapi16_reader_set_verify_flags(p->reader, UAPI16_VERIFY_NONE), -ECHILD);
        check_eq(uapi16_reader_set_verifier(p->fed, pkcs7, 1, &judge_ops, sizeof(judge_ops), NULL), -ECHILD);
        /* What they are given is checked first: -EINVAL, then -EOPNOTSUPP
         * and -E2BIG. */
        check_eq(uapi16_reader_set_verify_flags(p->fed, UINT64_C(1) << 1), -EOPNOTSUPP);
        check_eq(uapi16_reader_set_verifier(p->fed, NULL, 1, &later.ops, sizeof(later), NULL), -EINVAL);
        check_eq(uapi16_reader_set_verifier(p->fed, pkcs7, 1, &later.ops, sizeof(later), NULL), -E2BIG);
        check_eq(uapi16_writer_set_max_signatures(p->records, 1), -ECHILD);
        check_eq(uapi16_writer_set_signed_part_fn(p->records, keep_piece, NULL), -ECHILD);
        check_eq(uapi16_writer_set_max_signatures(p->finished_records, 1), -ECHILD);
        check_eq(uapi16_manifest_writer_set_max_signatures(p->created, 1), -ECHILD);
        check_eq(uapi16_manifest_writer_set_max_signatures(p->finished, 1), -ECHILD);
        check_eq(uapi16_file_object_order(p->root, &order), -ECHILD);
        check_eq(uapi16_file_object_order(p->reader_root, &order), -ECHILD);
        check_eq(uapi16_file_object_complete(p->root, &complete), -ECHILD);
        check_eq(uapi16_file_object_complete(p->reader_root, &complete), -ECHILD);
        check(!text && small == 77 && read_only == 77);
        check(!value && size == 77 && !root && order == 77 && complete == 77);

        /* What needs no object works as in the parent. */
        check_eq(uapi16_name_compare("a/x", "a-b"), UAPI16_NAME_BEFORE);
        check_str(uapi16_feature_name(UAPI16_FEATURE_MODE), "mode");
        check_eq(uapi16_feature_from_name("mode"), UAPI16_FEATURE_MODE);
        check_eq(uapi16_feature_next(UAPI16_FEATURE_NONE), UAPI16_FEATURE_MODE);
        check(uapi16_feature_is_default(UAPI16_FEATURE_MODE));
        check(!uapi16_feature_is_default(UAPI16_FEATURE_MTIME));

        /* Reports and errors are read as in the parent. */
        check_eq(files_of(p->report), 3);
        check_eq(uapi16_error_kind(p->error), UAPI16_ERROR_INVALID_ARGUMENT);
        check_eq(uapi16_error_errno(p->error), EINVAL);
        check_eq(uapi16_error_name_problem(p->error), UAPI16_NAME_PROBLEM_EMPTY_COMPONENT);
        check_eq(uapi16_error_record_number(p->error, &number), -ENODATA);
        check_str(uapi16_error_message(p->error), "not the name of a file object: name has an empty component");

        /* What the child makes itself is its own, and works. */
        check_eq(create_manifest(mine, p->out, "child", p->tree, UAPI16_ADD_NONE, &no_report, &e), 0);
        check_eq(files_of(no_report), 3);
        check_eq(uapi16_file_object_new("mine", &object, &e), 0);
        check_eq(uapi16_file_object_set_size(object, 2), 0);
        check_eq(uapi16_signature_object_new("pkcs7", &signature), 0);
        check_eq(uapi16_signature_object_set_key(signature, "mine", 4), 0);
        cursor = 0;
        check_eq(uapi16_file_object_next_source(object, UAPI16_ACCEPT_FILE, &cursor, &source, sizeof(source)), 1);
        check_str(source.file, "mine");
        check_eq(source.data_size, 2);
        sha = make_sha256();
        check_eq(uapi16_sha256_context_update(sha, "abc", 3), 0);
        check_eq(uapi16_sha256_context_finish(sha, &hash), 0);
        check_hash(&hash, SHA256_OF_ABC);
        check_eq(uapi16_manifest_writer_open(mine, fd, &writer, &e), 0);
        check_eq(new_and_begin(written, NULL, NULL, NULL, &records, &e), 0);
        check_eq(uapi16_reader_open(manifest, &reader, &e), 0);
        check_eq(uapi16_file_object_new("child", &own, &e), 0);
        check(!e);

        /* An object of the parent is none for a reader of the child to
         * fill: the read fails before it reads anything, and leaves the
         * object where it is, the parent's still. The reader hands out its
         * first file object after that, and its first signature object. */
        check_misuse(uapi16_reader_next(reader, &theirs, &e), &e, ECHILD);
        check(theirs == p->hello);
        check_eq(uapi16_file_object_name(p->hello, &text), -ECHILD);
        read_root(reader);
        check_eq(uapi16_reader_next(reader, &no_object, &e), UAPI16_READ_FILE);
        check_str(name_of(no_object), "mine");
        check_eq(uapi16_reader_next(reader, &no_object, &e), UAPI16_READ_SIGNATURES_BEGIN);
        check_misuse(uapi16_reader_next_signature(reader, &their_signature, &e), &e, ECHILD);
        check(their_signature == p->signature);
        check_eq(uapi16_signature_object_mechanism(p->signature, &text), -ECHILD);
        check(!text);
        check_eq(uapi16_reader_next_signature(reader, &no_signature, &e), UAPI16_READ_SIGNATURE);
        check_str(mechanism_of(no_signature), "pkcs7");
        check_eq(uapi16_reader_next_signature(reader, &no_signature, &e), UAPI16_READ_END);
        check(!e);

        /* A file object of the child takes a contents object of the child,
         * and none of the parent, and keeps what it had then. A file object
         * of the parent takes none, and the caller keeps what it handed
         * over where a call fails. */
        check_eq(uapi16_contents_object_new(&contents), 0);
        check_eq(uapi16_contents_object_set_url(contents, "https://example.com/child"), 0);
        check_eq(uapi16_file_object_add_contents_object(p->file, &contents), -ECHILD);
        check(contents);
        check_eq(uapi16_file_object_add_contents_object(own, &contents), 0);
        check(!contents);
        check_eq(uapi16_file_object_add_contents_object(own, &their_contents), -ECHILD);
        check(their_contents == p->contents);
        count = 77;
        check_eq(uapi16_file_object_contents(own, &count), 0);
        check_eq(count, 1);
        check_eq(uapi16_file_object_contents_object(own, 0, &lent), 0);
        check_str(url_of(lent), "https://example.com/child");
        /* So does a list: one with a contents object of the parent in it,
         * here the second of three, fails, and changes nothing, and the
         * caller keeps all of them. A file object of the parent takes no
         * list. One of the child takes the list of the child. */
        list[0] = make_contents("blobs/1");
        list[1] = their_contents;
        list[2] = make_contents("blobs/3");
        check_eq(uapi16_file_object_set_contents(own, list, ELEMENTSOF(list)), -ECHILD);
        check(list[0] && list[1] == p->contents && list[2]);
        count = 77;
        check_eq(uapi16_file_object_contents(own, &count), 0);
        check_eq(count, 1);
        list[1] = make_contents("blobs/2");
        check_eq(uapi16_file_object_set_contents(p->file, list, ELEMENTSOF(list)), -ECHILD);
        check(list[0] && list[1] && list[2]);
        check_eq(uapi16_file_object_set_contents(own, list, ELEMENTSOF(list)), 0);
        check(!list[0] && !list[1] && !list[2]);
        check_eq(uapi16_file_object_contents(own, &count), 0);
        check_eq(count, 3);

        /* An object of the parent is none for a writer of the child to
         * take either: a file object and a root for a writer, a file
         * object and a signature object for a writer of records, and a
         * root for a writer of records to begin with. Nothing is written
         * for them. */
        begun = size_of(written);
        check_misuse(uapi16_manifest_writer_add_object(writer, p->hello, &e), &e, ECHILD);
        check_misuse(uapi16_manifest_writer_add_object(writer, p->root, &e), &e, ECHILD);
        check_misuse(uapi16_writer_write_file(records, p->hello, &e), &e, ECHILD);
        check_misuse(uapi16_writer_write_signature(records, p->signature, &e), &e, ECHILD);
        check_misuse(new_and_begin(fd, p->root, NULL, NULL, &no_records, &e), &e, ECHILD);
        check_eq(uapi16_manifest_writer_add_object(writer, p->hello, NULL), -ECHILD);
        check_eq(uapi16_writer_write_file(records, p->hello, NULL), -ECHILD);
        check(!no_records);
        check_eq(size_of(written), begun);
        check_eq(size_of(fd), 0);
        check_eq(uapi16_manifest_writer_add_object(writer, object, &e), 0);
        check_eq(uapi16_writer_write_file(records, object, &e), 0);
        check_eq(uapi16_writer_write_signature(records, signature, &e), 0);
        check(!e);

        /* The object a call is given is looked at for its process before
         * the writer is for what it is: one of the child that is finished
         * fails for an object of the parent as one that is not does. With
         * an object of the child it says that it takes nothing more. */
        check_eq(uapi16_manifest_writer_finish(writer, NULL, &e), 0);
        check_eq(uapi16_writer_finish(records, &e), 0);
        check_misuse(uapi16_manifest_writer_add_object(writer, p->hello, &e), &e, ECHILD);
        check_misuse(uapi16_writer_write_file(records, p->hello, &e), &e, ECHILD);
        check_misuse(uapi16_writer_write_signature(records, p->signature, &e), &e, ECHILD);
        check_ended(uapi16_manifest_writer_add_object(writer, object, &e), &e);
        check_ended(uapi16_writer_write_file(records, object, &e), &e);
        check_ended(uapi16_writer_write_signature(records, signature, &e), &e);

        /* Freeing works, and neither writes nor links anything. */
        check(!uapi16_manifest_writer_free(p->created));
        check(!uapi16_manifest_writer_free(p->opened));
        check(!uapi16_manifest_writer_free(p->finished));
        check(!uapi16_manifest_options_free(p->o));
        check(!uapi16_manifest_options_free(p->for_partitions));
        check(!uapi16_manifest_report_free((uapi16_manifest_report *) p->report));
        check(!uapi16_error_free((uapi16_error *) p->error));
        check(!uapi16_file_object_free(p->file));
        check(!uapi16_file_object_free(p->hello));
        check(!uapi16_file_object_free(p->root));
        check(!uapi16_reader_free(p->reader));
        check(!uapi16_reader_free(p->signing));
        check(!uapi16_reader_free(p->fed));
        check(!uapi16_writer_free(p->records));
        check(!uapi16_writer_free(p->finished_records));
        check(!uapi16_signature_object_free(p->signature));
        check(!uapi16_contents_object_free(p->contents));
        check(!uapi16_sha256_context_free(p->sha));
        check(!uapi16_sha256_context_free(p->finished_sha));

        /* The descriptors those objects had on loan are open here once the
         * objects are freed: nothing closed the copy the child has of
         * them. */
        check_open(p->tree);
        check_open(p->out);
        check_open(p->opened_fd);
        check_open(p->records_fd);
        check_open(p->manifest_fd);
        check_open(p->signing_fd);
        check_open(null_fd);
}

static void test_fork(void) {
        static const uapi16_uuid_t uuid = { .bytes = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 } };
        _cleanup_(closep) int tree = make_tree("fork"), out = make_dir(tmp_fd, "fork-out");
        _cleanup_(closep) int fd = openat(out, "opened", O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
        _cleanup_(closep) int written = openat(out, "records", O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
        _cleanup_(closep) int manifest = scratch_file();
        _cleanup_(closep) int with_signature =
                manifest_file(ROOT FILE_OBJECT("a") SIGNATURE_OBJECT("openpgp") TRAILER);
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *for_partitions = make_options();
        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *created = NULL, *opened = NULL;
        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *finished = open_writer(o);
        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *none = NULL;
        _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *report = NULL;
        _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *first = NULL, *second = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL, *error = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *file = make_object("dir/file");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *hello = make_hello("hello");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *root = make_object("");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *link = make_link("link", "target");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *fetched = make_object("fetched");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *got = NULL, *no_object = NULL;
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL, *signing = NULL, *written_back = NULL;
        _cleanup_(uapi16_reader_freep) uapi16_reader *fed = NULL;
        _cleanup_(uapi16_writer_freep) uapi16_writer *records = NULL, *finished_records = NULL;
        _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *signature = NULL, *read_signature = NULL;
        _cleanup_(uapi16_contents_object_freep) uapi16_contents_object *contents = NULL;
        _cleanup_(uapi16_sha256_context_freep) uapi16_sha256_context *sha = make_sha256();
        _cleanup_(uapi16_sha256_context_freep) uapi16_sha256_context *finished_sha = make_sha256();
        _cleanup_(freep) char *expected = NULL, *made = NULL, *streamed = NULL, *child = NULL;
        size_t expected_size, made_size, streamed_size, child_size, begun, key_size = 0;
        uapi16_sha256_digest_t hash;
        const char *field = NULL;
        const void *key;
        struct forked parent;
        struct stat st;
        char name[32];
        int status, r;
        pid_t pid;

        check(fd >= 0 && written >= 0);
        expected = manifest_of(o, tree, UAPI16_ADD_NONE, &expected_size);
        check_eq(write_manifest(o, fd, tree, UAPI16_ADD_NONE, &report, &e), 0);
        empty(fd);
        r = set_features(for_partitions, FEATURES(DEFAULT_FEATURES, UAPI16_FEATURE_GPT_LABEL));
        check_eq(r, 0);

        /* A file object with every field. */
        unhex(SHA256_OF_HELLO, &hash);
        check_eq(uapi16_file_object_set_mode(file, 0644), 0);
        check_eq(uapi16_file_object_set_uid(file, 1), 0);
        check_eq(uapi16_file_object_set_gid(file, 2), 0);
        check_eq(uapi16_file_object_set_user_name(file, "user"), 0);
        check_eq(uapi16_file_object_set_group_name(file, "group"), 0);
        check_eq(uapi16_file_object_set_mtime_nsec(file, 3), 0);
        check_eq(uapi16_file_object_set_size(file, 6), 0);
        check_eq(uapi16_file_object_set_sha256(file, &hash), 0);
        check_eq(uapi16_file_object_set_major(file, 4), 0);
        check_eq(uapi16_file_object_set_minor(file, 5), 0);
        check_eq(uapi16_file_object_set_inode_token(file, 6), 0);
        check_eq(uapi16_file_object_add_user_xattr(file, "k", "v", 1), 0);
        check_eq(uapi16_file_object_set_read_only(file, UAPI16_READ_ONLY_NO), 0);
        check_eq(uapi16_file_object_set_inode_flags(file, FLAGS(NODUMP_FL, NODUMP_FL)), 0);
        check_eq(uapi16_file_object_set_dos_attributes(file, FLAGS(DOS_HIDDEN, 0)), 0);
        check_eq(set_literal(file, "target", 6), 0);
        check_eq(uapi16_file_object_set_fs_label(file, "label"), 0);
        check_eq(uapi16_file_object_set_fs_uuid(file, &uuid), 0);
        check_eq(uapi16_file_object_set_fat_serial(file, &(uint32_t) { 7 }), 0);
        check_eq(uapi16_file_object_add_extension(file, "xA", "1", NULL), 0);

        /* Two writers with a file object each, and one that is finished. */
        check_eq(uapi16_manifest_writer_create_at(o, out, "created", &created, &e), 0);
        check_eq(uapi16_manifest_writer_open(o, fd, &opened, &e), 0);
        check_eq(uapi16_manifest_writer_add_object(created, hello, &e), 0);
        check_eq(uapi16_manifest_writer_add_object(opened, hello, &e), 0);
        check_eq(uapi16_manifest_writer_finish(finished, NULL, &e), 0);
        check_eq(uapi16_file_object_new("a//b", &no_object, &error), -EINVAL);
        check(error);

        /* A reader that has handed out the first of many file objects, and
         * one that signature objects come from next. */
        check_eq(write(manifest, ROOT, strlen(ROOT)), (ssize_t) strlen(ROOT));
        for (int i = 0; i < MANY_OBJECTS; i++)
                check(dprintf(manifest, RS "{\"name\":\"file-%06d\"}\n", i) > 0);
        check_eq(write(manifest, TRAILER, strlen(TRAILER)), (ssize_t) strlen(TRAILER));
        reader = open_reader(manifest);
        got = next_object(reader, "file-000000");
        got = uapi16_file_object_free(got);
        signing = open_reader(with_signature);
        got = next_object(signing, "a");
        got = uapi16_file_object_free(got);
        check_eq(uapi16_reader_new(&fed), 0);
        check_eq(uapi16_reader_next(signing, &got, &e), UAPI16_READ_SIGNATURES_BEGIN);

        /* A writer of records that has written one, and one that is
         * finished. */
        check_eq(uapi16_signature_object_new("openpgp", &signature), 0);
        check_eq(uapi16_signature_object_set_key(signature, "key", 3), 0);
        check_eq(uapi16_signature_object_add_extension(signature, "xA", "1", NULL), 0);
        records = begin_records(NULL, written);

        /* A contents object with every field. */
        check_eq(uapi16_contents_object_new(&contents), 0);
        check_eq(uapi16_contents_object_set_url(contents, "https://example.com/blob"), 0);
        check_eq(uapi16_contents_object_set_encoding(contents, "gzip"), 0);
        check_eq(uapi16_contents_object_set_encoded_size(contents, 3), 0);
        check_eq(uapi16_contents_object_set_encoded_sha256(contents, &hash), 0);
        check_eq(uapi16_contents_object_set_original_size(contents, 6), 0);
        check_eq(uapi16_contents_object_set_original_sha256(contents, &hash), 0);
        check_eq(uapi16_contents_object_set_offset(contents, 1), 0);
        check_eq(uapi16_contents_object_add_http_header(contents, "Accept", "*/*"), 0);
        check_eq(uapi16_contents_object_add_extension(contents, "xA", "1", NULL), 0);
        /* A file object with its data at a URL, and the strings of its
         * source made. */
        {
                _cleanup_(uapi16_contents_object_freep) uapi16_contents_object *at_url = make_contents(NULL);
                uapi16_http_header_t field;
                uapi16_source_t source;
                size_t cursor = 0;

                check_eq(uapi16_contents_object_set_url(at_url, "https://example.com/fetched"), 0);
                check_eq(uapi16_contents_object_add_http_header(at_url, "Accept", "*/*"), 0);
                check_eq(uapi16_file_object_add_contents_object(fetched, &at_url), 0);
                check_eq(uapi16_file_object_next_source(fetched, UAPI16_ACCEPT_URL, &cursor, &source,
                                                        sizeof(source)),
                         1);
                check_eq(uapi16_file_object_source_http_header(fetched, 0, 0, &field), 0);
        }
        check_eq(uapi16_writer_write_file(records, hello, &e), 0);
        begun = size_of(written);
        finished_records = begin_records(NULL, null_fd);
        check_eq(uapi16_writer_finish(finished_records, &e), 0);

        /* A hash that has seen a part of its data, and one that is
         * finished. */
        check_eq(uapi16_sha256_context_update(sha, "hel", 3), 0);
        check_eq(uapi16_sha256_context_finish(finished_sha, &hash), 0);
        check(!e);

        parent = (struct forked) {
                .o = o,
                .for_partitions = for_partitions,
                .created = created,
                .opened = opened,
                .finished = finished,
                .report = report,
                .error = error,
                .file = file,
                .hello = hello,
                .root = root,
                .link = link,
                .fetched = fetched,
                .reader = reader,
                .reader_root = root_of(reader),
                .signing = signing,
                .fed = fed,
                .records = records,
                .finished_records = finished_records,
                .signature = signature,
                .contents = contents,
                .sha = sha,
                .finished_sha = finished_sha,
                .tree = tree,
                .out = out,
                .opened_fd = fd,
                .records_fd = written,
                .manifest_fd = manifest,
                .signing_fd = with_signature,
        };
        fflush(NULL);
        pid = fork();
        check(pid >= 0);
        if (pid == 0) {
                check_child(&parent);
                fflush(NULL);
                _exit(EXIT_SUCCESS);
        }
        check_eq(waitpid(pid, &status, 0), pid);
        check(WIFEXITED(status));
        check_eq(WEXITSTATUS(status), EXIT_SUCCESS);

        /* The descriptors that are on loan are open in the parent, whose
         * objects the child freed in its own memory alone. */
        check_open(tree);
        check_open(out);
        check_open(fd);
        check_open(written);
        check_open(manifest);
        check_open(with_signature);
        check_open(null_fd);

        /* The child wrote nothing and linked nothing, and what it freed is
         * all there in the parent, which finishes. */
        check_eq(fstatat(out, "created", &st, 0), -1);
        check_eq(errno, ENOENT);
        check_eq(size_of(fd), 0);
        check_eq(size_of(written), begun);
        check_eq(uapi16_manifest_writer_finish(created, &first, &e), 0);
        check_eq(uapi16_manifest_writer_finish(opened, &second, &e), 0);
        check(!e);
        check_ended(uapi16_manifest_writer_add_object(finished, hello, &e), &e);
        check_eq(files_of(first), 1);
        check_eq(files_of(second), 1);
        opened = uapi16_manifest_writer_free(opened);
        r = uapi16_manifest_writer_open(for_partitions, fd, &none, &e);
        check_error(r, e, UAPI16_ERROR_INVALID_ARGUMENT, EINVAL, NULL, CHECK_FEATURE);
        check_eq(uapi16_error_feature(e), UAPI16_FEATURE_GPT_LABEL);
        e = uapi16_error_free(e);
        made = read_file(out, "created", &made_size);
        streamed = read_all(fd, &streamed_size);
        check_manifest(made, made_size);
        check_same(streamed, streamed_size, made, made_size);
        child = read_file(out, "child", &child_size);
        check_same(child, child_size, expected, expected_size);

        /* The reader reads on where it was: the child read nothing of its
         * manifest. */
        for (int i = 1; i < MANY_OBJECTS; i++) {
                snprintf(name, sizeof(name), "file-%06d", i);
                got = next_object(reader, name);
                got = uapi16_file_object_free(got);
        }
        check_ends(reader);
        check_eq(uapi16_reader_next_signature(signing, &read_signature, &e), UAPI16_READ_SIGNATURE);
        check_str(mechanism_of(read_signature), "openpgp");
        read_signature = uapi16_signature_object_free(read_signature);
        check_eq(uapi16_reader_next_signature(signing, &read_signature, &e), UAPI16_READ_END);

        /* The writer of records writes on, and its manifest has what the
         * parent wrote. */
        check_eq(uapi16_writer_write_signature(records, signature, &e), 0);
        check_eq(uapi16_writer_finish(records, &e), 0);
        check_eq(uapi16_writer_finish(finished_records, &e), 0);
        records = uapi16_writer_free(records);
        written_back = open_reader(written);
        got = next_object(written_back, "hello");
        got = uapi16_file_object_free(got);
        check_eq(uapi16_reader_next(written_back, &got, &e), UAPI16_READ_SIGNATURES_BEGIN);
        check_eq(uapi16_reader_next_signature(written_back, &read_signature, &e), UAPI16_READ_SIGNATURE);
        key = key_of(read_signature, &key_size);
        check_same(key, key_size, "key", 3);
        check_eq(uapi16_signature_object_extension_value(read_signature, "xA", &field), 0);
        check_str(field, "1");
        read_signature = uapi16_signature_object_free(read_signature);
        check_eq(uapi16_reader_next_signature(written_back, &read_signature, &e), UAPI16_READ_END);

        /* The hash goes on with its data. */
        check_eq(uapi16_sha256_context_update(sha, "lo", 2), 0);
        check_eq(uapi16_sha256_context_finish(sha, &hash), 0);
        check_hash(&hash, SHA256_OF_HELLO);
        check_eq(uapi16_sha256_context_update(finished_sha, "x", 1), -ESTALE);
        check(!e);
}

/* How many files test_scratch_files() gives a writer, each with two names
 * of the longest size: more file objects and more hard links than a writer
 * keeps in memory. */
#define SCRATCH_INODES 5000

/* How many files a writer has something in once it has that many file
 * objects: the one it keeps both its file objects and its hard links in. */
#define SCRATCH_FILES 1

/* How many descriptors test_scratch_files() and test_failed_walks() look
 * through for the files a writer keeps on disk: more than the process has
 * open. */
#define SCRATCH_DESCRIPTORS 256

/* Notes in `unnamed` which descriptors of the process are regular files
 * without a name that hold something, as the files do that a writer keeps
 * file objects and hard links in. */
static void unnamed_files(bool unnamed[static SCRATCH_DESCRIPTORS]) {
        for (int fd = 0; fd < SCRATCH_DESCRIPTORS; fd++) {
                struct stat st;

                unnamed[fd] = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_nlink == 0 &&
                              st.st_size > 0;
        }
}

/* The name of a file of test_scratch_files(): `link` is 'a' or 'b' for the
 * first or the second name of the file `inode`. */
static void scratch_name(char name[static UAPI16_NAME_MAX + 1], int inode, char link) {
        char start[16];
        int n = snprintf(start, sizeof(start), "%06d%c", inode, link);

        memset(name, 'n', UAPI16_NAME_MAX);
        memcpy(name, start, (size_t) n);
        name[UAPI16_NAME_MAX] = 0;
}

/* Whether the call that returned `r` found no room where it writes.
 * test_scratch_files() needs about 100 MiB there, and is skipped with a
 * line where a file system has less. */
static bool no_room(int r) {
        if (r != -ENOSPC)
                return false;
        fprintf(stderr, "skipping the scratch files of a writer: no room for them here, about 100 MiB\n");
        return true;
}

/* Adds the files of test_scratch_files() to `w`, the last one first. Then
 * the writer keeps file objects and hard links on disk, in a file that was
 * not among `before`, which this checks. Notes that file in `scratch`. */
static bool add_scratch_files(uapi16_manifest_writer *w, const bool before[static SCRATCH_DESCRIPTORS],
                              bool scratch[static SCRATCH_DESCRIPTORS]) {
        char name[UAPI16_NAME_MAX + 1];
        size_t count = 0;

        for (int inode = SCRATCH_INODES - 1; inode >= 0; inode--)
                for (char link = 'a'; link <= 'b'; link++) {
                        _cleanup_(uapi16_file_object_freep) uapi16_file_object *o = NULL;
                        int r;

                        scratch_name(name, inode, link);
                        check_eq(uapi16_file_object_new(name, &o, NULL), 0);
                        check_eq(uapi16_file_object_set_size(o, 0), 0);
                        check_eq(uapi16_file_object_set_inode_token(o, (uapi16_inode_token_t) inode + 1), 0);
                        r = uapi16_manifest_writer_add_object(w, o, NULL);
                        if (no_room(r))
                                return false;
                        check_eq(r, 0);
                }
        unnamed_files(scratch);
        for (int fd = 0; fd < SCRATCH_DESCRIPTORS; fd++) {
                scratch[fd] = scratch[fd] && !before[fd];
                count += scratch[fd];
        }
        check_eq(count, SCRATCH_FILES);
        return true;
}

/* Checks that the manifest in the file `fd` has every file of
 * test_scratch_files(), with its two names as the names of one file. */
static void check_scratch_files(int fd) {
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *o = NULL;
        uapi16_reader *reader = open_reader(fd);
        char name[UAPI16_NAME_MAX + 1];
        uapi16_inode_token_t last = UAPI16_INODE_TOKEN_NONE;

        for (int inode = 0; inode < SCRATCH_INODES; inode++) {
                uapi16_inode_token_t first = 0, second = 0;

                scratch_name(name, inode, 'a');
                check_eq(uapi16_reader_next(reader, &o, NULL), UAPI16_READ_FILE);
                check_str(name_of(o), name);
                check_eq(uapi16_file_object_inode_token(o, &first), 0);
                scratch_name(name, inode, 'b');
                check_eq(uapi16_reader_next(reader, &o, NULL), UAPI16_READ_FILE);
                check_str(name_of(o), name);
                check_eq(uapi16_file_object_inode_token(o, &second), 0);
                check_eq(second, first);
                check(first != last);
                last = first;
        }
        check_eq(uapi16_reader_next(reader, &o, NULL), UAPI16_READ_END);
        uapi16_reader_free(reader);
}

/* A writer of a large manifest keeps file objects and hard links in a file
 * of its own, which the child of a fork() has open as well. A child that
 * frees the writer leaves it as it is: the parent finishes and has the
 * whole manifest, in a new file and in a file of its own. A writer whose
 * file was emptied fails, with EIO for an error that no system call gave
 * an errno. */
static void test_scratch_files(void) {
        _cleanup_(closep) int out = make_dir(tmp_fd, "scratch-out");
        _cleanup_(closep) int fd = openat(out, "opened", O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *emptied = NULL;
        _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *report = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        bool before[SCRATCH_DESCRIPTORS], scratch[SCRATCH_DESCRIPTORS];
        int r;

        check(o && fd >= 0);
        for (int created = 0; created < 2; created++) {
                _cleanup_(closep) int created_fd = -1;
                _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *w = NULL;
                int status;
                pid_t pid;

                unnamed_files(before);
                if (created)
                        check_eq(uapi16_manifest_writer_create_at(o, out, "created", &w, &e), 0);
                else
                        check_eq(uapi16_manifest_writer_open(o, fd, &w, &e), 0);
                if (!add_scratch_files(w, before, scratch))
                        return;

                fflush(NULL);
                pid = fork();
                check(pid >= 0);
                if (pid == 0) {
                        uapi16_manifest_writer_free(w);
                        /* Its copy of the options as well, so that it
                         * leaves nothing behind that a check for leaks
                         * would find. */
                        uapi16_manifest_options_free(o);
                        _exit(EXIT_SUCCESS);
                }
                check_eq(waitpid(pid, &status, 0), pid);
                check(WIFEXITED(status));
                check_eq(WEXITSTATUS(status), EXIT_SUCCESS);

                /* The parent has every file object and every hard link
                 * still, and a new file gets its name from it. */
                r = uapi16_manifest_writer_finish(w, &report, &e);
                if (no_room(r))
                        return;
                check_eq(r, 0);
                check(!e);
                check_eq(files_of(report), 2 * SCRATCH_INODES);
                report = uapi16_manifest_report_free(report);
                if (created) {
                        created_fd = openat(out, "created", O_RDONLY | O_CLOEXEC);
                        check(created_fd >= 0);
                }
                check_scratch_files(created ? created_fd : fd);
                check_eq(count_entries(tmp_fd, "scratch-out"), (size_t) 1 + (size_t) created);
        }
        check_eq(unlinkat(out, "created", 0), 0);

        /* The file of a writer is emptied behind its back, as a child did
         * that did not leave it alone. The writer finds that when it reads
         * it, and fails. */
        empty(fd);
        unnamed_files(before);
        check_eq(uapi16_manifest_writer_open(o, fd, &emptied, &e), 0);
        if (!add_scratch_files(emptied, before, scratch))
                return;
        for (int scratch_fd = 0; scratch_fd < SCRATCH_DESCRIPTORS; scratch_fd++)
                if (scratch[scratch_fd])
                        check_eq(ftruncate(scratch_fd, 0), 0);
        /* A finish again fails as the first one did. */
        for (int i = 0; i < 2; i++) {
                r = uapi16_manifest_writer_finish(emptied, &report, &e);
                check_error(r, e, UAPI16_ERROR_IO, EIO, NULL, 0);
                check(!report);
                e = uapi16_error_free(e);
        }
}

/* How many directories inside each other the files of test_failed_walks()
 * are in, each with a name as long as a name gets: as many as leave room
 * for the name of a file in the last of them. */
#define WALK_DEPTH 15

/* How many files test_failed_walks() makes there, each with two names. A
 * walk keeps their hard links on disk before it has come to half of their
 * names. */
#define WALK_INODES 5000

/* How many descriptors of the files of a walk test_failed_walks() holds
 * at most: more than a walk has of them. */
#define WALK_FILES_MAX 16

/* What test_failed_walks() stops a walk with, and what it holds of the
 * files the walk keeps on disk. */
static struct {
        /* The watch of the directory the walk reads. */
        int watch;
        /* Which descriptors the process had before the walk. */
        bool before[SCRATCH_DESCRIPTORS];
        /* The limit that leaves the process no descriptor to open. */
        struct rlimit none;
        /* Whether a signal came for the walk, and whether it was stopped. */
        volatile sig_atomic_t signaled, stopped;
        /* A copy of each descriptor the walk had of a file without a name
         * when it was stopped. */
        int held[WALK_FILES_MAX];
        size_t count;
} walk;

/* Runs when the walk of test_failed_walks() has read on in its directory.
 * Once the walk keeps something on disk, in files without a name that the
 * process did not have before, this takes a copy of each descriptor of
 * such a file, and leaves the process no descriptor to open. The walk
 * fails at the next file it opens. */
static void stop_walk(int signal) {
        char events[sizeof(struct inotify_event) + NAME_MAX + 1];
        int found[WALK_FILES_MAX], saved = errno;
        bool with_data = false;
        size_t n = 0;

        (void) signal;
        /* A watch that is not read says nothing of the next read. */
        while (read(walk.watch, events, sizeof(events)) > 0)
                ;
        walk.signaled = 1;
        for (int fd = 0; !walk.stopped && fd < SCRATCH_DESCRIPTORS && n < WALK_FILES_MAX; fd++) {
                struct stat st;

                if (walk.before[fd] || fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) || st.st_nlink > 0)
                        continue;
                found[n++] = fd;
                with_data = with_data || st.st_size > 0;
        }
        if (with_data) {
                for (size_t i = 0; i < n; i++)
                        walk.held[i] = fcntl(found[i], F_DUPFD_CLOEXEC, 0);
                walk.count = n;
                setrlimit(RLIMIT_NOFILE, &walk.none);
                walk.stopped = 1;
        }
        errno = saved;
}

/*
 * uapi16_manifest_writer_finish_signed_part() gives back the files a writer
 * keeps on disk at once: each of them is empty when the call returns,
 * before the writer is freed, where the call wrote the signed part and
 * where its callback failed. The test has a copy of each descriptor, as
 * the writer closes its own.
 */
static void test_scratch_files_of_a_signed_part(void) {
        _cleanup_(closep) int fd = scratch_file();
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        bool before[SCRATCH_DESCRIPTORS], scratch[SCRATCH_DESCRIPTORS];

        for (int fails = 0; fails < 2; fails++) {
                _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *w = NULL;
                _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
                struct pieces failing = { .fail_at = 1, .returns = -EPERM };
                int held[SCRATCH_DESCRIPTORS];
                size_t n = 0;
                int r;

                empty(fd);
                unnamed_files(before);
                check_eq(uapi16_manifest_writer_open(o, fd, &w, NULL), 0);
                if (!add_scratch_files(w, before, scratch))
                        return;
                for (int i = 0; i < SCRATCH_DESCRIPTORS; i++)
                        if (scratch[i])
                                held[n++] = fcntl(i, F_DUPFD_CLOEXEC, 0);
                if (fails) {
                        check_eq(uapi16_manifest_writer_set_signed_part_fn(w, keep_piece, &failing), 0);
                        r = uapi16_manifest_writer_finish_signed_part(w, NULL, &e);
                        check_error(r, e, UAPI16_ERROR_CALLBACK, EPERM, NULL, 0);
                } else {
                        check_eq(uapi16_manifest_writer_finish_signed_part(w, NULL, &e), 0);
                }
                for (size_t i = 0; i < n; i++) {
                        check(held[i] >= 0);
                        check_eq(size_of(held[i]), 0);
                        check_eq(close(held[i]), 0);
                }
        }
}

/*
 * A walk that fails leaves nothing in the files it kept on disk: each of
 * them is empty when uapi16_manifest_writer_add_tree() returns, before its
 * writer is freed, as after a walk whose manifest was written, and a new
 * file never gets its name. The files of the tree have two names each,
 * nearly as long as a name gets, and there are more of them than a writer
 * keeps the hard links of in memory. The kernel says when the walk reads
 * on in the directory of the files: a watch of it sends a signal for each
 * read to the thread that reads. The handler stops the walk once it has
 * files that hold something, and keeps a descriptor of each, through which
 * the test sees what is left in them. Where there is no such watch, there
 * is nothing to test.
 */
static void test_failed_walks(void) {
        const features_t unhashed = FEATURES(UAPI16_FEATURE_MODE, UAPI16_FEATURE_SIZE,
                                                  UAPI16_FEATURE_HARDLINK);
        _cleanup_(closep) int tree = make_dir(tmp_fd, "failed-walks");
        _cleanup_(closep) int out = make_dir(tmp_fd, "failed-walks-out");
        _cleanup_(closep) int fd = scratch_file(), dir = dup(tree), watch = -1;
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        struct f_owner_ex owner = { .type = F_OWNER_TID, .pid = (pid_t) syscall(SYS_gettid) };
        struct sigaction stop = { .sa_handler = stop_walk }, old;
        char component[COMPONENT_MAX + 1], path[64];
        struct rlimit limit;

        check(o && dir >= 0);
        check_eq(set_features(o, unhashed), 0);
        memset(component, 'd', COMPONENT_MAX);
        component[COMPONENT_MAX] = 0;
        for (int depth = 0; depth < WALK_DEPTH; depth++) {
                int next = make_dir(dir, component);

                close(dir);
                dir = next;
        }
        /* The path of the directory is longer than a path can be. */
        snprintf(path, sizeof(path), "/proc/self/fd/%d", dir);
        watch = inotify_init1(IN_CLOEXEC | IN_NONBLOCK);
        if (watch < 0 || inotify_add_watch(watch, path, IN_ACCESS) < 0) {
                fprintf(stderr, "skipping the walks that fail: %s\n", strerror(errno));
                return;
        }
        for (int inode = 0; inode < WALK_INODES; inode++) {
                char name[16], link[16];

                snprintf(name, sizeof(name), "%06da", inode);
                snprintf(link, sizeof(link), "%06db", inode);
                make_file(dir, name, "");
                check_eq(linkat(dir, name, dir, link, 0), 0);
        }
        check_eq(getrlimit(RLIMIT_NOFILE, &limit), 0);
        walk.none = limit;
        walk.none.rlim_cur = 0;
        walk.watch = watch;
        check_eq(sigaction(SIGIO, &stop, &old), 0);
        check_eq(fcntl(watch, F_SETOWN_EX, &owner), 0);
        check_eq(fcntl(watch, F_SETFL, O_ASYNC | O_NONBLOCK), 0);

        /* To a descriptor of the caller first, and to a new file then,
         * which is made once the descriptors the process had are noted:
         * the handler takes a copy of it as well where it has no name. The
         * writer has nothing left in its files once the walk failed, before
         * it is freed, and takes nothing more. */
        for (int way = 0; way < 2; way++) {
                _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *report = NULL;
                _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *w = NULL;
                _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
                int r;

                if (way == 0)
                        check_eq(uapi16_manifest_writer_open(o, fd, &w, NULL), 0);
                for (int i = 0; i < SCRATCH_DESCRIPTORS; i++)
                        walk.before[i] = fcntl(i, F_GETFD) >= 0;
                walk.signaled = walk.stopped = 0;
                walk.count = 0;
                if (way == 1)
                        check_eq(uapi16_manifest_writer_create_at(o, out, "created", &w, NULL), 0);
                r = uapi16_manifest_writer_add_tree(w, tree, UAPI16_ADD_NONE, &e);
                check_eq(setrlimit(RLIMIT_NOFILE, &limit), 0);
                if (!walk.signaled || (!walk.stopped && r == -ENOSPC)) {
                        fprintf(stderr, "skipping the walks that fail: %s\n",
                                walk.signaled ? "no room for what a walk keeps on disk, about 10 MiB" :
                                                "no signal for the read of a directory");
                        break;
                }

                /* The walk kept something on disk, and failed after that. */
                check(walk.stopped);
                check_eq(r, -EMFILE);
                check_eq(uapi16_error_kind(e), UAPI16_ERROR_IO);
                check_eq(uapi16_error_errno(e), EMFILE);
                for (size_t i = 0; i < walk.count; i++) {
                        check(walk.held[i] >= 0);
                        check_eq(size_of(walk.held[i]), 0);
                        check_eq(close(walk.held[i]), 0);
                }
                check_eq(size_of(fd), 0);
                check_eq(count_entries(tmp_fd, "failed-walks-out"), 0);
                e = uapi16_error_free(e);
                check_ended(uapi16_manifest_writer_finish(w, &report, &e), &e);
                check(!report);
        }

        check_eq(close(watch), 0);
        watch = -1;
        check_eq(sigaction(SIGIO, &old, NULL), 0);
}

/*
 * A finish that fails once the new file has its name leaves the file under
 * the name, with the whole manifest in it. Here the file is synced, and
 * its directory can't be opened for the sync of it: it may be written and
 * searched, but not read. A writer of options whose syncing was turned on
 * and off again syncs nothing, and finishes in that directory. A process
 * that may read any directory, as root may, has nothing to test.
 */
static void test_failed_sync(void) {
        _cleanup_(closep) int out = make_dir(tmp_fd, "sync-out"), fd = -1;
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *w = NULL;
        _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *report = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *file = make_hello("file"), *got = NULL;
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        struct stat st;
        int r;

        check_eq(uapi16_manifest_options_set_sync(o, true), 0);
        check_eq(uapi16_manifest_writer_create_at(o, out, "m", &w, &e), 0);
        check_eq(uapi16_manifest_writer_add_object(w, file, &e), 0);

        /* A directory that may be written and searched, and not read. */
        check_eq(fstat(out, &st), 0);
        check_eq(fchmod(out, 0300), 0);
        fd = openat(tmp_fd, "sync-out", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        r = uapi16_manifest_writer_finish(w, &report, &e);
        check_eq(fchmod(out, st.st_mode & ALLPERMS), 0);
        if (fd >= 0) {
                fprintf(stderr, "skipping a finish whose sync fails: the process may read any directory\n");
                return;
        }
        check_error(r, e, UAPI16_ERROR_IO, EACCES, NULL, 0);
        check(!report);

        /* The file has its name, and the manifest in it is whole. */
        check_eq(count_entries(tmp_fd, "sync-out"), 1);
        fd = openat(out, "m", O_RDONLY | O_CLOEXEC);
        check(fd >= 0);
        reader = open_reader(fd);
        got = next_object(reader, "file");
        check_ends(reader);

        /* Syncing that was turned on and off again is off: the finish has
         * no directory to open, and succeeds where the one above failed. */
        {
                _cleanup_(closep) int unsynced_fd = -1;
                _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *off = make_options();
                _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *unsynced = NULL;
                _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *written = NULL;
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *listed = NULL;
                _cleanup_(uapi16_reader_freep) uapi16_reader *back = NULL;
                _cleanup_(uapi16_error_freep) uapi16_error *none = NULL;

                check_eq(uapi16_manifest_options_set_sync(off, true), 0);
                check_eq(uapi16_manifest_options_set_sync(off, false), 0);
                check_eq(uapi16_manifest_writer_create_at(off, out, "unsynced", &unsynced, &none), 0);
                check_eq(uapi16_manifest_writer_add_object(unsynced, file, &none), 0);
                check_eq(fchmod(out, 0300), 0);
                r = uapi16_manifest_writer_finish(unsynced, &written, &none);
                check_eq(fchmod(out, st.st_mode & ALLPERMS), 0);
                check_eq(r, 0);
                check(written && !none);
                check_eq(count_entries(tmp_fd, "sync-out"), 2);
                unsynced_fd = openat(out, "unsynced", O_RDONLY | O_CLOEXEC);
                check(unsynced_fd >= 0);
                back = open_reader(unsynced_fd);
                listed = next_object(back, "file");
                check_ends(back);
        }
}

/* Runs `body` in a child of this process, and returns what the child exits
 * with. */
static int in_child(int (*body)(void *), void *argument) {
        int status;
        pid_t pid;

        fflush(NULL);
        pid = fork();
        check(pid >= 0);
        if (pid == 0) {
                int code = body(argument);

                fflush(NULL);
                _exit(code);
        }
        check_eq(waitpid(pid, &status, 0), pid);
        check(WIFEXITED(status));
        return WEXITSTATUS(status);
}

/* What madvise() notes of the pages that are wiped in a child of a fork(),
 * which is how the library tells a child, and what it is asked to do with
 * the next call for such a page. */
static struct {
        /* How many pages there are, and the first of them. */
        atomic_size_t count;
        void *pages[16];
        /* Whether the next call for such a page says that it has come,
         * and waits until it may go on. */
        atomic_bool hold;
        sem_t held, released;
} wiped;

/*
 * The madvise() of this program and of the library in it. It takes the
 * place of the one of the C library and does what that one does. For
 * test_forks() it also notes each page that it made one that is wiped in a
 * child, and it holds such a call where the test asks for that.
 */
int madvise(void *address, size_t size, int advice) {
        int r;

        if (advice == MADV_WIPEONFORK && atomic_exchange(&wiped.hold, false)) {
                check_eq(sem_post(&wiped.held), 0);
                while (sem_wait(&wiped.released) < 0)
                        check_eq(errno, EINTR);
        }
        r = (int) syscall(SYS_madvise, address, size, advice);
        if (advice == MADV_WIPEONFORK && r == 0) {
                size_t n = atomic_fetch_add(&wiped.count, 1);

                if (n < ELEMENTSOF(wiped.pages))
                        wiped.pages[n] = address;
        }
        return r;
}

/*
 * The malloc() of everything that is linked into this program, which the
 * linker makes it with --wrap=malloc: the test itself and, where it is
 * linked statically, the library. It is the malloc() of the C library, and
 * it holds a thread that asked for that in its next call, until the thread
 * is released. The shared library allocates past it, so nothing of that
 * one is held.
 */
void *__real_malloc(size_t size);
void *__wrap_malloc(size_t size);
static _Thread_local bool hold_malloc;
static sem_t malloc_held, malloc_released;

void *__wrap_malloc(size_t size) {
        if (hold_malloc) {
                hold_malloc = false;
                check_eq(sem_post(&malloc_held), 0);
                while (sem_wait(&malloc_released) < 0)
                        check_eq(errno, EINTR);
        }
        return __real_malloc(size);
}

/*
 * The free() of everything that is linked into this program, which the
 * linker makes it with --wrap=free, as it makes malloc(). It is the free()
 * of the C library. While a thread of a test sets `freed.marker`, it looks
 * at every block the thread frees first: it counts them, and those that
 * still hold the marker. The shared library frees past it, so nothing of
 * that one is looked at.
 */
void __real_free(void *address);
void __wrap_free(void *address);
static _Thread_local struct {
        const char *marker;
        size_t blocks, marked;
} freed;

void __wrap_free(void *address) {
        if (address && freed.marker) {
                freed.blocks++;
                if (memmem(address, malloc_usable_size(address), freed.marker, strlen(freed.marker)))
                        freed.marked++;
        }
        __real_free(address);
}

/* Whether the kernel has memory that is wiped in a child of a fork(), by
 * which the library tells a child. Without it nothing tells a child, and
 * the library checks nothing. */
static bool wipes_on_fork(void) {
        long size = sysconf(_SC_PAGESIZE);
        void *page;
        bool wipes;

        check(size > 0);
        page = mmap(NULL, (size_t) size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        check(page != MAP_FAILED);
        /* Not by the madvise() of this program, which would note the page. */
        wipes = syscall(SYS_madvise, page, (size_t) size, MADV_WIPEONFORK) == 0;
        check_eq(munmap(page, (size_t) size), 0);
        return wipes;
}

/* Whether the page at `address` is wiped in a child of a fork(): its
 * mapping has "wf" among its VmFlags in /proc/self/smaps. A page that is
 * not mapped is none. -1 where that file can't be read. */
static int wiped_in_a_child(const void *address) {
        const uintptr_t page = (uintptr_t) address;
        FILE *f = fopen("/proc/self/smaps", "re");
        bool inside = false, wiped_there = false;
        char line[PATH_MAX + 128];

        if (!f)
                return -1;
        while (fgets(line, sizeof(line), f)) {
                unsigned long long start, end;

                if (sscanf(line, "%llx-%llx ", &start, &end) == 2)
                        inside = start <= page && page < end;
                else if (inside && strncmp(line, "VmFlags:", strlen("VmFlags:")) == 0)
                        wiped_there = strstr(line, " wf") != NULL;
        }
        check_eq(fclose(f), 0);
        return wiped_there;
}

/* What a process of test_forks() has of the processes it comes from: a
 * computation that each of them made. */
struct lineage {
        uapi16_sha256_context *parent_context, *child_context;
};

/* A grandchild can use neither what its parent made nor what the parent of
 * that made, and can use what it makes itself. */
static int grandchild(void *argument) {
        const struct lineage *lineage = argument;
        uapi16_sha256_context *own = make_sha256();

        check_eq(uapi16_sha256_context_update(lineage->parent_context, "x", 1), -ECHILD);
        check_eq(uapi16_sha256_context_update(lineage->child_context, "x", 1), -ECHILD);
        check_eq(uapi16_sha256_context_update(own, "x", 1), 0);
        uapi16_sha256_context_free(own);
        return EXIT_SUCCESS;
}

/* A child that makes a child of its own, and is the process it was after
 * that. */
static int child_with_grandchild(void *argument) {
        struct lineage *lineage = argument;

        lineage->child_context = make_sha256();
        check_eq(uapi16_sha256_context_update(lineage->parent_context, "x", 1), -ECHILD);
        check_eq(uapi16_sha256_context_update(lineage->child_context, "x", 1), 0);
        check_eq(in_child(grandchild, lineage), EXIT_SUCCESS);
        check_eq(uapi16_sha256_context_update(lineage->child_context, "y", 1), 0);
        check_eq(uapi16_sha256_context_update(lineage->parent_context, "x", 1), -ECHILD);
        uapi16_sha256_context_free(lineage->child_context);
        return EXIT_SUCCESS;
}

/* A child that makes a child before it has used the library itself. */
static int idle_child_with_grandchild(void *argument) {
        struct lineage *lineage = argument;
        struct lineage own = { .parent_context = lineage->parent_context, .child_context = lineage->parent_context };

        check_eq(in_child(grandchild, &own), EXIT_SUCCESS);
        check_eq(uapi16_sha256_context_update(lineage->parent_context, "x", 1), -ECHILD);
        return EXIT_SUCCESS;
}

/* How many threads of a child use the library for the first time at once. */
#define RACERS 8

struct race {
        pthread_barrier_t start;
        uapi16_sha256_context *parent_context;
        uapi16_sha256_context *made[RACERS];
};

struct racer {
        struct race *race;
        size_t number;
};

static void *race_in_child(void *argument) {
        struct racer *racer = argument;
        struct race *race = racer->race;
        int r = pthread_barrier_wait(&race->start);

        check(r == 0 || r == PTHREAD_BARRIER_SERIAL_THREAD);
        check_eq(uapi16_sha256_context_update(race->parent_context, "x", 1), -ECHILD);
        race->made[racer->number] = make_sha256();
        check_eq(uapi16_sha256_context_update(race->made[racer->number], "x", 1), 0);
        return NULL;
}

/* The first calls of a child come from several threads at once. They agree
 * on which process this is: each is told that the object of the parent is
 * not one of its process, and what one of them makes, another one uses. */
static int child_with_threads(void *argument) {
        struct race race = { .parent_context = argument };
        struct racer racers[RACERS];
        pthread_t threads[RACERS];

        check_eq(pthread_barrier_init(&race.start, NULL, RACERS), 0);
        for (size_t i = 0; i < RACERS; i++) {
                racers[i] = (struct racer) { .race = &race, .number = i };
                check_eq(pthread_create(&threads[i], NULL, race_in_child, &racers[i]), 0);
        }
        for (size_t i = 0; i < RACERS; i++)
                check_eq(pthread_join(threads[i], NULL), 0);
        for (size_t i = 0; i < RACERS; i++) {
                check_eq(uapi16_sha256_context_update(race.made[i], "y", 1), 0);
                uapi16_sha256_context_free(race.made[i]);
        }
        check_eq(uapi16_sha256_context_update(race.parent_context, "x", 1), -ECHILD);
        check_eq(pthread_barrier_destroy(&race.start), 0);
        return EXIT_SUCCESS;
}

/* The child of the first process of a PID namespace, which is the first
 * process of a namespace of its own: it has the PID of its parent, and is
 * told that it is a child all the same. */
static int child_with_the_pid_of_its_parent(void *argument) {
        check_eq(getpid(), 1);
        check_eq(uapi16_sha256_context_update(argument, "x", 1), -ECHILD);
        return EXIT_SUCCESS;
}

static int first_of_a_namespace(void *argument) {
        uapi16_sha256_context *sha = make_sha256();
        int code;

        (void) argument;
        check_eq(getpid(), 1);
        check_eq(uapi16_sha256_context_update(sha, "x", 1), 0);
        if (unshare(CLONE_NEWPID) < 0)
                return EXIT_SKIPPED;
        code = in_child(child_with_the_pid_of_its_parent, sha);
        check_eq(uapi16_sha256_context_update(sha, "y", 1), 0);
        uapi16_sha256_context_free(sha);
        return code;
}

/* Makes a user and a PID namespace, of which its child is the first
 * process. */
static int namespace_of_its_own(void *argument) {
        if (unshare(CLONE_NEWUSER | CLONE_NEWPID) < 0)
                return EXIT_SKIPPED;
        return in_child(first_of_a_namespace, argument);
}

/* What the test is told to do when it runs itself once more, and the path
 * it runs itself by. The last three come with a directory to do it in. */
#define WITHOUT_WIPE_ON_FORK "--without-wipe-on-fork"
#define FORK_IN_THE_FIRST_CALL "--fork-in-the-first-call"
#define FIRST_CALLS_AT_ONCE "--first-calls-at-once"
#define FORK_IN_THE_FIRST_ASK "--fork-in-the-first-ask"
#define WITHOUT_TMPFILE "--without-tmpfile"
#define WITH_A_LINKED_NAME "--with-a-linked-name"
#define WITH_A_NAME_LEFT "--with-a-name-left"
#define WITH_A_NAME_THROUGH_PROCFS "--with-a-name-through-procfs"
static const char *self_path;

/* Runs the test once more, as a process that has used nothing of the
 * library yet and does what `what` says, with `argument` if that is not
 * NULL. Returns what it exits with. */
static int in_new_process(const char *what, const char *argument) {
        int status;
        pid_t pid;

        fflush(NULL);
        pid = fork();
        check(pid >= 0);
        if (pid == 0) {
                execl(self_path, self_path, what, argument, (char *) NULL);
                _exit(EXIT_FAILURE);
        }
        check_eq(waitpid(pid, &status, 0), pid);
        check(WIFEXITED(status));
        return WEXITSTATUS(status);
}

/* How long the first call of a child may take. One that takes longer waits
 * for something that never comes, and the child is killed. */
#define FIRST_CALL_SECONDS 30

/* Forks while another thread is in the first call of the process: in the
 * madvise() of it. The child has this thread alone. Its own first call
 * comes back all the same: it waits for nothing that the other thread of
 * its parent was about to do. */
static void *fork_in_a_first_call(void *argument) {
        int status;
        pid_t pid;

        (void) argument;
        while (sem_wait(&wiped.held) < 0)
                check_eq(errno, EINTR);
        fflush(NULL);
        pid = fork();
        check(pid >= 0);
        if (pid == 0) {
                uapi16_sha256_context *own;

                alarm(FIRST_CALL_SECONDS);
                own = make_sha256();
                check_eq(uapi16_sha256_context_update(own, "x", 1), 0);
                uapi16_sha256_context_free(own);
                fflush(NULL);
                _exit(EXIT_SUCCESS);
        }
        check_eq(sem_post(&wiped.released), 0);
        check_eq(waitpid(pid, &status, 0), pid);
        check(WIFEXITED(status));
        check_eq(WEXITSTATUS(status), EXIT_SUCCESS);
        return NULL;
}

/* What the test does when test_forks() runs it with
 * FORK_IN_THE_FIRST_CALL: it makes its first call of the library while
 * another thread forks, see fork_in_a_first_call(). Returns what the
 * process exits with. */
static int fork_in_the_first_call(void) {
        uapi16_sha256_context *sha;
        pthread_t thread;

        check_eq(sem_init(&wiped.held, 0, 0), 0);
        check_eq(sem_init(&wiped.released, 0, 0), 0);
        check_eq(pthread_create(&thread, NULL, fork_in_a_first_call, NULL), 0);
        atomic_store(&wiped.hold, true);
        sha = make_sha256();
        /* A first call that asked for no such page was not held, and the
         * other thread forks after it. */
        if (atomic_exchange(&wiped.hold, false))
                check_eq(sem_post(&wiped.held), 0);
        check_eq(pthread_join(thread, NULL), 0);
        check_eq(uapi16_sha256_context_update(sha, "x", 1), 0);
        uapi16_sha256_context_free(sha);
        return EXIT_SUCCESS;
}

static void *race_to_the_first_call(void *argument) {
        struct racer *racer = argument;
        struct race *race = racer->race;
        int r = pthread_barrier_wait(&race->start);

        check(r == 0 || r == PTHREAD_BARRIER_SERIAL_THREAD);
        race->made[racer->number] = make_sha256();
        check_eq(uapi16_sha256_context_update(race->made[racer->number], "x", 1), 0);
        return NULL;
}

/* What the test does when test_forks() runs it with FIRST_CALLS_AT_ONCE:
 * the first calls of the process come from several threads at once. They
 * agree on which process this is: what one of them makes, another one
 * uses. And they agree on one page that is wiped in a child: of the pages
 * they made for that, one is left, and there is one where the kernel has
 * such pages. Returns what the process exits with. */
static int first_calls_at_once(void) {
        struct race race = { .parent_context = NULL };
        struct racer racers[RACERS];
        pthread_t threads[RACERS];
        size_t made, left = 0;

        check_eq(pthread_barrier_init(&race.start, NULL, RACERS), 0);
        for (size_t i = 0; i < RACERS; i++) {
                racers[i] = (struct racer) { .race = &race, .number = i };
                check_eq(pthread_create(&threads[i], NULL, race_to_the_first_call, &racers[i]), 0);
        }
        for (size_t i = 0; i < RACERS; i++)
                check_eq(pthread_join(threads[i], NULL), 0);
        for (size_t i = 0; i < RACERS; i++) {
                check_eq(uapi16_sha256_context_update(race.made[i], "y", 1), 0);
                uapi16_sha256_context_free(race.made[i]);
        }
        check_eq(pthread_barrier_destroy(&race.start), 0);

        made = atomic_load(&wiped.count);
        check(made <= RACERS);
        for (size_t i = 0; i < made; i++) {
                int r = wiped_in_a_child(wiped.pages[i]);

                if (r < 0) {
                        fprintf(stderr, "skipping the pages that are left of the first calls: "
                                        "no /proc/self/smaps here\n");
                        return EXIT_SUCCESS;
                }
                left += (size_t) r;
        }
        check_eq(left, wipes_on_fork() ? 1 : 0);
        return EXIT_SUCCESS;
}

/* A string that the library makes when it is first asked for, and keeps:
 * the function that asks for it, which stores it and returns 0, the object
 * it is a string of, what a child of a fork() gets instead of the string,
 * and what the thread that asked first got. */
struct ask {
        int (*string)(const void *object, const char **ret);
        const void *object;
        /* 0, where the child gets the string, or -ECHILD for an object of
         * its parent. */
        int in_a_child;
        const char *got;
        /* Whether the thread went through its ask without being held, as
         * with the shared library, which shows nothing. */
        bool not_held;
};

static int ask_feature_name(const void *object, const char **ret) {
        (void) object;
        *ret = uapi16_feature_name(UAPI16_FEATURE_MODE);
        return 0;
}

static int ask_object_name(const void *object, const char **ret) {
        return uapi16_file_object_name(object, ret);
}

static int ask_mechanism(const void *object, const char **ret) {
        return uapi16_signature_object_mechanism(object, ret);
}

/* Asks for a string for the first time, and is held in the malloc() that
 * makes the string, where the malloc() of this program is the one of the
 * library. */
static void *first_ask(void *argument) {
        struct ask *ask = argument;

        hold_malloc = true;
        check_eq(ask->string(ask->object, &ask->got), 0);
        /* An ask that allocated past the malloc() of this program was not
         * held, and whoever waits for that goes on now. */
        if (hold_malloc) {
                hold_malloc = false;
                ask->not_held = true;
                check_eq(sem_post(&malloc_held), 0);
        }
        return NULL;
}

/* A thread is in its first ask for a string, and a child is forked then.
 * The child has no such thread. It asks for the same string and gets it,
 * or -ECHILD for an object of its parent: it waits for nothing that the
 * thread of its parent was about to do.
 * With `here`, this thread asks as well while the other one is held, and
 * both get the one string that is kept. */
static void fork_in_a_first_ask(struct ask *ask, bool here) {
        const char *got = NULL;
        pthread_t thread;
        int status;
        pid_t pid;

        check_eq(sem_init(&malloc_held, 0, 0), 0);
        check_eq(sem_init(&malloc_released, 0, 0), 0);
        check_eq(pthread_create(&thread, NULL, first_ask, ask), 0);
        while (sem_wait(&malloc_held) < 0)
                check_eq(errno, EINTR);
        fflush(NULL);
        pid = fork();
        check(pid >= 0);
        if (pid == 0) {
                int r;

                alarm(FIRST_CALL_SECONDS);
                r = ask->string(ask->object, &got);
                _exit(r == ask->in_a_child && (r < 0 || got) ? EXIT_SUCCESS : EXIT_FAILURE);
        }
        check_eq(waitpid(pid, &status, 0), pid);
        check(WIFEXITED(status));
        check_eq(WEXITSTATUS(status), EXIT_SUCCESS);
        if (here)
                check_eq(ask->string(ask->object, &got), 0);
        check_eq(sem_post(&malloc_released), 0);
        check_eq(pthread_join(thread, NULL), 0);
        check(ask->got);
        if (here)
                check(got == ask->got);
        check_eq(sem_destroy(&malloc_held), 0);
        check_eq(sem_destroy(&malloc_released), 0);
}

/* What the test does when test_forks() runs it with FORK_IN_THE_FIRST_ASK:
 * a child is forked while another thread asks for a string that the
 * library makes then, see fork_in_a_first_ask(): for a name that is a
 * constant of the library, for a string of a file object and for the one
 * of a signature object. The child gets the name, and -ECHILD for the two
 * objects. The name is one that nothing asked for yet in this process, and
 * two threads ask for it at once. An object is used by one thread at a
 * time. Returns what the process exits with. */
static int fork_in_the_first_ask(void) {
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *o = make_object("name");
        _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *signature = NULL;
        struct ask name = { .string = ask_feature_name };
        struct ask object_ask = { .string = ask_object_name, .object = o, .in_a_child = -ECHILD };
        struct ask signature_ask = { .string = ask_mechanism, .in_a_child = -ECHILD };

        check_eq(uapi16_signature_object_new("mechanism", &signature), 0);
        signature_ask.object = signature;
        fork_in_a_first_ask(&name, true);
        check_str(name.got, "mode");
        fork_in_a_first_ask(&object_ask, false);
        check_str(object_ask.got, "name");
        fork_in_a_first_ask(&signature_ask, false);
        check_str(signature_ask.got, "mechanism");
        /* All three were held, or none was. */
        check(name.not_held == object_ask.not_held && name.not_held == signature_ask.not_held);
        return name.not_held ? EXIT_SKIPPED : EXIT_SUCCESS;
}

/* What a process that nothing tells from its children shares with one of
 * them: a computation and a writer. */
struct untold {
        uapi16_sha256_context *sha;
        uapi16_manifest_writer *writer;
};

/* Gives this process the seccomp filter `filter` of `size` instructions,
 * next to those it has. Returns false where it can't have one. */
static bool filter_calls(struct sock_filter *filter, size_t size) {
        struct sock_fprog program = { .len = (unsigned short) size, .filter = filter };

        return prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 &&
               syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &program) == 0;
}

/* Keeps this process from the system call `nr` where its argument
 * `argument`, counted from 0, has one of the bits `bits`, with a seccomp
 * filter that fails such a call with `error`. Returns false where the
 * process can't have a filter. */
static bool refuse_flag(long nr, size_t argument, uint32_t bits, int error) {
        /* Where the low half of that argument of a system call is. */
        const size_t flags = offsetof(struct seccomp_data, args) + argument * sizeof(uint64_t) +
                             (BYTE_ORDER == BIG_ENDIAN ? sizeof(uint32_t) : 0);
        struct sock_filter filter[] = {
                BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
                BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t) nr, 0, 3),
                BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t) flags),
                BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, bits, 0, 1),
                BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (uint32_t) error),
                BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };

        return filter_calls(filter, ELEMENTSOF(filter));
}

/* Keeps this process from files without a name: an openat() with O_TMPFILE
 * fails with EOPNOTSUPP, as on a file system that has no such files. A new
 * file is in its directory under a temporary name then, on any file
 * system. Returns false where the process can't have a filter. */
static bool refuse_tmpfile(void) {
        if (!refuse_flag(SYS_openat, 2, O_TMPFILE & ~O_DIRECTORY, EOPNOTSUPP))
                return false;
        check_eq(openat(AT_FDCWD, ".", O_TMPFILE | O_RDWR | O_CLOEXEC, 0600), -1);
        check_eq(errno, EOPNOTSUPP);
        return true;
}

/* Keeps this process from giving a file without a name its name by its
 * descriptor: a linkat() with AT_EMPTY_PATH fails with ENOENT, as Linux
 * before 6.10 fails it for a process that may not look up any name. Such a
 * file gets its name through the link procfs has for its descriptor then.
 * Returns false where the process can't have a filter. */
static bool refuse_link_by_descriptor(void) {
        if (!refuse_flag(SYS_linkat, 4, AT_EMPTY_PATH, ENOENT))
                return false;
        check_eq(syscall(SYS_linkat, -1, "", -1, "", AT_EMPTY_PATH), -1);
        check_eq(errno, ENOENT);
        return true;
}

/* Keeps this process from the system call `nr`, with a seccomp filter
 * that fails every call of it with `error`. Returns false where the
 * process can't have a filter. */
static bool refuse_call(long nr, int error) {
        struct sock_filter filter[] = {
                BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
                BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t) nr, 0, 1),
                BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (uint32_t) error),
                BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };

        if (!filter_calls(filter, ELEMENTSOF(filter)))
                return false;
        check_eq(syscall(nr, -1, NULL, -1, NULL, 0), -1);
        check_eq(errno, error);
        return true;
}

/* Keeps this process from the system call `nr` where the low 32 bits of its
 * argument `argument`, counted from 0, are `value`, with a seccomp filter
 * that fails such a call with `error`. Returns false where the process
 * can't have a filter. */
static bool refuse_value(long nr, size_t argument, uint32_t value, int error) {
        /* Where the low half of that argument of a system call is. */
        const size_t low = offsetof(struct seccomp_data, args) + argument * sizeof(uint64_t) +
                           (BYTE_ORDER == BIG_ENDIAN ? sizeof(uint32_t) : 0);
        struct sock_filter filter[] = {
                BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
                BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t) nr, 0, 3),
                BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t) low),
                BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, value, 0, 1),
                BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (uint32_t) error),
                BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };

        return filter_calls(filter, ELEMENTSOF(filter));
}

/*
 * What a child of test_unreadable_uuid() does, which returns what it exits
 * with: FS_IOC_GETFSUUID fails with ENOTTY for it, as on Linux before 6.9 and
 * for btrfs. It writes a manifest of `tree` that records the UUID and the
 * volume serial number of the file system, and checks that `left_out` were
 * left out.
 */
static int unreadable_uuid(int tree, uint64_t left_out) {
        _cleanup_(closep) int fd = scratch_file();
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *report = NULL;
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        uapi16_uuid_t uuid;

        if (!refuse_value(SYS_ioctl, 1, (uint32_t) GET_FS_UUID, ENOTTY))
                return EXIT_SKIPPED;
        check(!tells_fs_uuid(tree));
        check_eq(set_features(o, FEATURES(DEFAULT_FEATURES, UAPI16_FEATURE_FS_UUID, UAPI16_FEATURE_FAT_SERIAL)), 0);
        check_eq(write_manifest(o, fd, tree, UAPI16_ADD_NONE, &report, &e), 0);
        check_eq(fields_omitted_of(report), left_out);
        reader = open_reader(fd);
        check_eq(uapi16_file_object_fs_uuid(root_of(reader), &uuid), -ENODATA);
        return EXIT_SUCCESS;
}

/* Runs unreadable_uuid() for `tree` and `left_out` in a child, and returns
 * false where the child can't have a seccomp filter. */
static bool check_unreadable_uuid(int tree, uint64_t left_out) {
        int status;
        pid_t pid;

        fflush(NULL);
        pid = fork();
        check(pid >= 0);
        if (pid == 0) {
                int code = unreadable_uuid(tree, left_out);

                fflush(NULL);
                _exit(code);
        }
        check_eq(waitpid(pid, &status, 0), pid);
        check(WIFEXITED(status));
        if (WEXITSTATUS(status) == EXIT_SKIPPED)
                return false;
        check_eq(WEXITSTATUS(status), EXIT_SUCCESS);
        return true;
}

/* A manifest that records the UUID of the file system is written of a tree
 * on a file system whose UUID the kernel doesn't tell, as before Linux 6.9.
 * The report counts it as a field that was left out. FAT has none, whatever
 * the kernel tells, and leaves nothing out, with its volume serial number
 * read. */
static void test_unreadable_uuid(void) {
        _cleanup_(closep) int tree = make_dir(tmp_fd, "unreadable-uuid"), fat_tree = -1;
        const char *fat = getenv(FAT_DIR);

        make_file(tree, "file", "hello");
        if (!check_unreadable_uuid(tree, 1)) {
                fprintf(stderr, "skipping an unreadable UUID: no seccomp filter here\n");
                return;
        }
        if (!fat) {
                fprintf(stderr, "skipping an unreadable UUID on FAT: %s names no directory\n", FAT_DIR);
                return;
        }
        fat_tree = open(fat, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        check(fat_tree >= 0);
        check(check_unreadable_uuid(fat_tree, 0));
}

/*
 * What the test does when test_forks() runs it with WITHOUT_TMPFILE: a
 * process keeps itself from files without a name, see refuse_tmpfile(). A
 * new file is in its directory under a temporary name then, and a child
 * that frees its writer leaves that name alone, see
 * check_freed_in_a_child(). Returns what the process exits with.
 */
static int without_tmpfile(void) {
        const char *tmpdir = getenv("TMPDIR");
        _cleanup_(closep) int dir = -1;
        char path[PATH_MAX];

        if (!refuse_tmpfile())
                return EXIT_SKIPPED;

        snprintf(path, sizeof(path), "%s/uapi16-capi-XXXXXX", tmpdir && *tmpdir ? tmpdir : "/tmp");
        check(mkdtemp(path));
        dir = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        check(dir >= 0);
        check_freed_in_a_child(dir);
        check_eq(rmdir(path), 0);
        return EXIT_SUCCESS;
}

/* How the new file of linked_name() comes to its name. */
enum linked {
        /* It has a temporary name, which is linked and then removed. */
        LINKED,
        /* The same, but the temporary name can't be removed. */
        LINKED_AND_LEFT,
        /* It has no name, and is linked through procfs to a temporary
         * name, which is linked and then removed. */
        LINKED_THROUGH_PROCFS,
};

/* Says why a part of test_linked_names() can't run here. Returns what its
 * process exits with. ci.yml matches the start of the line, so that the C
 * job of CI fails where a part did not run. */
static int skip_linked_name(const char *why) {
        fprintf(stderr, "skipping a new file that gets its name by a link: %s\n", why);
        return EXIT_SKIPPED;
}

/*
 * What the test does when test_linked_names() runs it for the directory
 * `path`: a process keeps itself from the rename that replaces nothing,
 * see refuse_call(), as a file system does that has none. A new file gets
 * its name by a link of a temporary name then, and the temporary name is
 * removed once the file has its own. `how` says where the temporary name
 * comes from. The process keeps itself from files without a name, see
 * refuse_tmpfile(), so the file has the temporary name from the start. Or
 * it keeps itself from linking a file by its descriptor, see
 * refuse_link_by_descriptor(), so a file without a name gets the temporary
 * name through procfs. With LINKED_AND_LEFT the process keeps itself from
 * removing a name as well. The finish fails then, and the file keeps both
 * names. The temporary one is left since nothing can remove it, as on a
 * file system that refuses to, and not since the writer forgot it. Returns
 * what the process exits with.
 */
static int linked_name(const char *path, enum linked how) {
        _cleanup_(closep) int dir = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC), fd = -1;
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = NULL;
        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *w = NULL;
        _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *report = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *file = NULL, *got = NULL;
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        const bool left = how == LINKED_AND_LEFT, unnamed = how == LINKED_THROUGH_PROCFS;
        const size_t names = left ? 2 : 1;
        struct stat st;
        int r;

        check(dir >= 0);
        if (unnamed) {
                /* What that way takes besides the filters: procfs, and a
                 * directory that has files without a name. */
                if (faccessat(AT_FDCWD, "/proc/self/fd", F_OK, 0) < 0)
                        return skip_linked_name("no /proc here");
                fd = openat(dir, ".", O_TMPFILE | O_RDWR | O_CLOEXEC, 0600);
                if (fd < 0)
                        return skip_linked_name("no file without a name here");
                check_eq(close(fd), 0);
                fd = -1;
        }
        if (!(unnamed ? refuse_link_by_descriptor() : refuse_tmpfile()) ||
            !refuse_call(SYS_renameat2, EINVAL) || (left && !refuse_call(SYS_unlinkat, EPERM)))
                return skip_linked_name("no seccomp filter here");

        o = make_options();
        file = make_hello("file");
        check_eq(uapi16_manifest_writer_create_at(o, dir, "m", &w, &e), 0);
        check_eq(uapi16_manifest_writer_add_object(w, file, &e), 0);
        /* The name the file has until it gets its own, if it has one. */
        check_eq(count_entries(dir, "."), unnamed ? 0 : 1);
        check_eq(faccessat(dir, "m", F_OK, 0), -1);

        r = uapi16_manifest_writer_finish(w, &report, &e);
        if (left) {
                check_error(r, e, UAPI16_ERROR_IO, EPERM, NULL, 0);
                check(!report);
        } else {
                check_eq(r, 0);
                check(!e);
                check_eq(files_of(report), 1);
        }

        /* The file has its name, and the manifest in it is whole. What is
         * in the directory besides is its temporary name, where that could
         * not be removed. A free of the writer changes nothing of that. */
        check_eq(count_entries(dir, "."), names);
        w = uapi16_manifest_writer_free(w);
        check_eq(count_entries(dir, "."), names);
        fd = openat(dir, "m", O_RDONLY | O_CLOEXEC);
        check(fd >= 0);
        check_eq(fstat(fd, &st), 0);
        check_eq(st.st_nlink, names);
        reader = open_reader(fd);
        got = next_object(reader, "file");
        check_ends(reader);
        return EXIT_SUCCESS;
}

/* The child of a process without memory that is wiped in a child. Nothing
 * tells it from its parent: its calls on the objects of its parent go on
 * as in the parent, and it frees the writer of its parent as the parent
 * would. */
static int child_without_wipe_on_fork(void *argument) {
        struct untold *untold = argument;
        uapi16_sha256_context *own = make_sha256();

        check_eq(uapi16_sha256_context_update(untold->sha, "x", 1), 0);
        check_eq(uapi16_sha256_context_update(own, "x", 1), 0);
        uapi16_sha256_context_free(own);
        uapi16_manifest_writer_free(untold->writer);
        return EXIT_SUCCESS;
}

/*
 * What the test does when test_forks() runs it with WITHOUT_WIPE_ON_FORK:
 * a process that has used nothing of the library yet keeps itself from
 * memory that is wiped in a child, with a seccomp filter that refuses the
 * advice MADV_WIPEONFORK of madvise() with EINVAL, as a kernel does that
 * has none. The library has nothing to tell a child by then, and nothing
 * to fall back to: the calls go on, in a child as in its parent, and
 * nothing waits or stops. A child that frees a writer frees it as its
 * parent would. That empties no file the writer keeps, so the writer of
 * the parent finishes all the same. What such a free takes with it is the
 * name a new file has until all of it is written, on a file system that
 * gives it one, see test_fat(). Returns what the process exits with.
 */
static int without_wipe_on_fork(void) {
        /* Where the low half of the third argument of a system call is. */
        const uint32_t advice = offsetof(struct seccomp_data, args[2]) +
                                (BYTE_ORDER == BIG_ENDIAN ? sizeof(uint32_t) : 0);
        struct sock_filter filter[] = {
                BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
                BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_madvise, 0, 3),
                BPF_STMT(BPF_LD | BPF_W | BPF_ABS, advice),
                BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, MADV_WIPEONFORK, 0, 1),
                BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EINVAL),
                BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = NULL;
        _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *report = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        _cleanup_(closep) int out = -1;
        bool before[SCRATCH_DESCRIPTORS], scratch[SCRATCH_DESCRIPTORS], spilled;
        long size = sysconf(_SC_PAGESIZE);
        struct untold untold = { .sha = NULL };
        uapi16_sha256_digest_t hash;
        void *page;
        int r;

        if (!filter_calls(filter, ELEMENTSOF(filter)))
                return EXIT_SKIPPED;
        check(size > 0);
        page = mmap(NULL, (size_t) size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        check(page != MAP_FAILED);
        check_eq(madvise(page, (size_t) size, MADV_WIPEONFORK), -1);
        check_eq(errno, EINVAL);
        check_eq(madvise(page, (size_t) size, MADV_DONTNEED), 0);
        check_eq(munmap(page, (size_t) size), 0);

        /* A computation, and a writer that keeps file objects in files of
         * its own. These are the first calls of the process. */
        untold.sha = make_sha256();
        check_eq(uapi16_sha256_context_update(untold.sha, "a", 1), 0);
        o = make_options();
        out = memfd_create("manifest", MFD_CLOEXEC);
        check(o && out >= 0);
        unnamed_files(before);
        check_eq(uapi16_manifest_writer_open(o, out, &untold.writer, &e), 0);
        spilled = add_scratch_files(untold.writer, before, scratch);
        if (!spilled)
                untold.writer = uapi16_manifest_writer_free(untold.writer);

        check_eq(in_child(child_without_wipe_on_fork, &untold), EXIT_SUCCESS);

        /* What the child did to its copy of the computation did nothing to
         * the one of the parent. */
        check_eq(uapi16_sha256_context_update(untold.sha, "bc", 2), 0);
        check_eq(uapi16_sha256_context_finish(untold.sha, &hash), 0);
        check_hash(&hash, SHA256_OF_ABC);
        uapi16_sha256_context_free(untold.sha);
        /* The files of the writer are those of the child as well, and the
         * child left them as they are when it freed its copy. */
        if (spilled) {
                r = uapi16_manifest_writer_finish(untold.writer, &report, &e);
                if (!no_room(r)) {
                        check_eq(r, 0);
                        check_eq(files_of(report), 2 * SCRATCH_INODES);
                }
        }
        uapi16_manifest_writer_free(untold.writer);
        return EXIT_SUCCESS;
}

/* A fork is told in the child, however the child came to be: the child of
 * a child, one that makes a child before it uses the library, one whose
 * first calls come from several threads at once, one that has the PID of
 * its parent, one that is forked while another thread makes the first call
 * of its parent or asks for a string the first time. The parent is the
 * process it was after each of them. In a process that can't have memory
 * that is wiped in a child, nothing tells a child, and its calls go on. */
static void test_forks(void) {
        _cleanup_(uapi16_sha256_context_freep) uapi16_sha256_context *sha = make_sha256();
        struct lineage lineage = { .parent_context = sha };
        uapi16_sha256_digest_t hash;
        int code;

        check_eq(uapi16_sha256_context_update(sha, "a", 1), 0);
        check_eq(in_child(child_with_grandchild, &lineage), EXIT_SUCCESS);
        check_eq(in_child(idle_child_with_grandchild, &lineage), EXIT_SUCCESS);
        check_eq(in_child(child_with_threads, sha), EXIT_SUCCESS);
        check_eq(uapi16_sha256_context_update(sha, "b", 1), 0);

        code = in_child(namespace_of_its_own, sha);
        if (code == EXIT_SKIPPED)
                fprintf(stderr, "skipping a child with the PID of its parent: no user and PID namespace here\n");
        else
                check_eq(code, EXIT_SUCCESS);

        check_eq(in_new_process(FORK_IN_THE_FIRST_CALL, NULL), EXIT_SUCCESS);
        check_eq(in_new_process(FIRST_CALLS_AT_ONCE, NULL), EXIT_SUCCESS);
        code = in_new_process(FORK_IN_THE_FIRST_ASK, NULL);
        if (code == EXIT_SKIPPED)
                fprintf(stderr, "skipping a fork in a first ask for a string: the shared library allocates "
                                "past the malloc() of the test\n");
        else
                check_eq(code, EXIT_SUCCESS);
        /* ci.yml matches the starts of the next two skip lines, so that the
         * C job of CI fails where a part under a seccomp filter did not
         * run. */
        code = in_new_process(WITHOUT_TMPFILE, NULL);
        if (code == EXIT_SKIPPED)
                fprintf(stderr, "skipping a new file under a temporary name: no seccomp filter here\n");
        else
                check_eq(code, EXIT_SUCCESS);
        code = in_new_process(WITHOUT_WIPE_ON_FORK, NULL);
        if (code == EXIT_SKIPPED)
                fprintf(stderr, "skipping a fork that nothing tells: no seccomp filter here\n");
        else
                check_eq(code, EXIT_SUCCESS);

        /* What the children did to their copies did nothing to this one. */
        check_eq(uapi16_sha256_context_update(sha, "c", 1), 0);
        check_eq(uapi16_sha256_context_finish(sha, &hash), 0);
        check_hash(&hash, SHA256_OF_ABC);
}

/* A new file gets its name by a link where its file system has no rename
 * that replaces nothing. Three processes that keep themselves from that
 * rename make a manifest that way, each in a directory of its own, see
 * linked_name(). One that can't run here says why. */
static void test_linked_names(void) {
        static const struct {
                const char *what, *dir;
        } parts[] = {
                { WITH_A_LINKED_NAME, "linked-name" },
                { WITH_A_NAME_LEFT, "name-left" },
                { WITH_A_NAME_THROUGH_PROCFS, "name-through-procfs" },
        };
        char path[PATH_MAX];

        for (size_t i = 0; i < ELEMENTSOF(parts); i++) {
                int code;

                check_eq(mkdirat(tmp_fd, parts[i].dir, 0755), 0);
                check((size_t) snprintf(path, sizeof(path), "%s/%s", tmp_path, parts[i].dir) < sizeof(path));
                code = in_new_process(parts[i].what, path);
                check(code == EXIT_SUCCESS || code == EXIT_SKIPPED);
        }
}

/* The objects that go from thread to thread, one of every kind, and what
 * the threads do with them. */
struct step {
        uapi16_manifest_writer *writer;
        uapi16_manifest_report *report;
        uapi16_error *error;
        uapi16_file_object *file, *refused, *got;
        uapi16_reader *reader;
        uapi16_writer *records;
        uapi16_signature_object *signature;
        uapi16_sha256_context *sha;
        uapi16_sha256_digest_t hash;
        uint64_t files;
        int r;
};

static void *add_in_thread(void *argument) {
        struct step *step = argument;

        check_eq(uapi16_manifest_writer_add_object(step->writer, step->file, NULL), 0);
        check_eq(uapi16_writer_write_file(step->records, step->file, NULL), 0);
        check_eq(uapi16_reader_next(step->reader, &step->got, NULL), UAPI16_READ_FILE);
        check_eq(uapi16_signature_object_set_key(step->signature, "key", 3), 0);
        check_eq(uapi16_sha256_context_update(step->sha, "hel", 3), 0);
        check_eq(uapi16_file_object_set_fs_label(step->refused, "label"), 0);
        step->r = uapi16_manifest_writer_add_object(step->writer, step->refused, &step->error);
        return NULL;
}

static void *finish_in_thread(void *argument) {
        struct step *step = argument;
        uapi16_file_object *none = NULL;

        check_eq(uapi16_writer_write_signature(step->records, step->signature, NULL), 0);
        check_eq(uapi16_writer_finish(step->records, NULL), 0);
        check_eq(uapi16_reader_next(step->reader, &none, NULL), UAPI16_READ_END);
        check_eq(uapi16_sha256_context_update(step->sha, "lo", 2), 0);
        check_eq(uapi16_sha256_context_finish(step->sha, &step->hash), 0);
        step->r = uapi16_manifest_writer_finish(step->writer, &step->report, NULL);
        return NULL;
}

static void *read_in_thread(void *argument) {
        struct step *step = argument;

        step->files = files_of(step->report);
        check_eq(uapi16_error_errno(step->error), EBADMSG);
        check_str(uapi16_error_path(step->error), "refused");
        check_str(uapi16_error_field(step->error), "fsLabel");
        check_str(name_of(step->got), "a");
        check_str(name_of(step->file), "hello");
        check_str(mechanism_of(step->signature), "openpgp");
        return NULL;
}

static void *free_in_thread(void *argument) {
        struct step *step = argument;

        step->writer = uapi16_manifest_writer_free(step->writer);
        step->report = uapi16_manifest_report_free(step->report);
        step->error = uapi16_error_free(step->error);
        step->file = uapi16_file_object_free(step->file);
        step->refused = uapi16_file_object_free(step->refused);
        step->got = uapi16_file_object_free(step->got);
        step->reader = uapi16_reader_free(step->reader);
        step->records = uapi16_writer_free(step->records);
        step->signature = uapi16_signature_object_free(step->signature);
        step->sha = uapi16_sha256_context_free(step->sha);
        return NULL;
}

/* How many threads read what nothing changes at the same time, and how
 * often each does. */
#define READERS 4
#define ROUNDS 200

/* A file object, a report and an error that nothing changes, and what lets
 * the threads that read them start together. */
struct shared {
        pthread_barrier_t start;
        const uapi16_file_object *file;
        const uapi16_manifest_report *report;
        const uapi16_error *error;
};

static void *read_shared(void *argument) {
        struct shared *shared = argument;
        int r = pthread_barrier_wait(&shared->start);

        check(r == 0 || r == PTHREAD_BARRIER_SERIAL_THREAD);
        for (int i = 0; i < ROUNDS; i++) {
                uapi16_sha256_digest_t hash;
                uapi16_source_t source;
                uint32_t mode = 0;
                uapi16_flags_t flags = FLAGS(0, 0);
                uint64_t size = 0, record = 0;
                size_t count = 0, value_size = 0;
                const char *name = NULL;
                const void *value = NULL;

                check_str(name_of(shared->file), "dir/file");
                check_str(user_name_of(shared->file), "user");
                check_str(group_name_of(shared->file), "group");
                check_eq(type_of(shared->file), S_IFREG);
                check_eq(uapi16_file_object_mode(shared->file, &mode), 0);
                check_eq(mode, 0644);
                check_eq(uapi16_file_object_size(shared->file, &size), 0);
                check_eq(size, 5);
                check_eq(uapi16_file_object_sha256(shared->file, &hash), 0);
                check_hash(&hash, SHA256_OF_HELLO);
                check_eq(uapi16_file_object_user_xattrs(shared->file, &count), 0);
                check_eq(count, 2);
                check_eq(user_xattr_of(shared->file, 1, &name, &value, &value_size), 0);
                check_str(name, "b");
                check_same(value, value_size, "two", 3);
                check_eq(uapi16_file_object_inode_flags(shared->file, &flags), 0);
                check_eq(flags.stated, NODUMP_FL);
                check_eq(flags.set, 0);
                check_eq(read_only_of(shared->file), UAPI16_READ_ONLY_NO);
                check(first_source(shared->file, SOURCE_KINDS, &source));
                check_str(source.file, "dir/file");
                check(states(shared->file, UAPI16_FEATURE_USER_XATTR));
                check_eq(uapi16_file_object_check_validity(shared->file, 0, NULL), 0);

                check_eq(files_of(shared->report), 1);
                check_eq(bytes_of(shared->report), 5);
                check_eq(uapi16_error_kind(shared->error), UAPI16_ERROR_MANIFEST);
                check_eq(uapi16_error_errno(shared->error), EBADMSG);
                check_str(uapi16_error_path(shared->error), "refused");
                check_str(uapi16_error_field(shared->error), "fsLabel");
                check_str(problem_name(shared->error), "fieldNotPermitted");
                check_eq(uapi16_error_record_number(shared->error, &record), -ENODATA);
        }
        return NULL;
}

static void test_threads(void) {
        void *(*const steps[])(void *) = { add_in_thread, finish_in_thread, read_in_thread, free_in_thread };
        _cleanup_(closep) int out = make_dir(tmp_fd, "threads-out"), written = scratch_file();
        _cleanup_(closep) int manifest = manifest_file(ROOT FILE_OBJECT("a") TRAILER);
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *w = NULL;
        _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *report = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *file = make_hello("dir/file");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *refused = make_object("refused");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *counted = make_hello("counted");
        _cleanup_(uapi16_error_freep) uapi16_error *error = NULL;
        _cleanup_(freep) char *made = NULL, *records = NULL;
        struct step step = { .file = make_hello("hello"), .refused = make_object("refused") };
        struct shared shared;
        pthread_t readers[READERS];
        size_t made_size, records_size;

        check_eq(uapi16_manifest_writer_create_at(o, out, "m", &step.writer, NULL), 0);
        step.records = begin_records(NULL, written);
        step.reader = open_reader(manifest);
        check_eq(uapi16_signature_object_new("openpgp", &step.signature), 0);
        step.sha = make_sha256();

        /* An object is used by one thread at a time, which need not be the
         * one that made it. Each step here is a thread of its own. */
        for (size_t i = 0; i < ELEMENTSOF(steps); i++) {
                pthread_t thread;

                check_eq(pthread_create(&thread, NULL, steps[i], &step), 0);
                check_eq(pthread_join(thread, NULL), 0);
                if (steps[i] == add_in_thread)
                        check_eq(step.r, -EBADMSG);
                if (steps[i] == finish_in_thread)
                        check_eq(step.r, 0);
        }
        check_eq(step.files, 1);
        check_hash(&step.hash, SHA256_OF_HELLO);
        check(!step.writer && !step.report && !step.error && !step.file && !step.refused && !step.got);
        check(!step.reader && !step.records && !step.signature && !step.sha);

        made = read_file(out, "m", &made_size);
        check_manifest(made, made_size);
        check(strstr(made, "\"name\":\"hello\""));
        records = read_all(written, &records_size);
        check_manifest(records, records_size);
        check(strstr(records, "\"mechanism\":\"openpgp\""));

        /* A file object that no thread changes is read from several threads
         * at the same time, and so are a report and an error. The strings
         * they hand out are asked for by all of the threads first. */
        check_eq(uapi16_file_object_set_mode(file, 0644), 0);
        check_eq(uapi16_file_object_set_user_name(file, "user"), 0);
        check_eq(uapi16_file_object_set_group_name(file, "group"), 0);
        check_eq(uapi16_file_object_add_user_xattr(file, "b", "two", 3), 0);
        check_eq(uapi16_file_object_add_user_xattr(file, "a", "one", 3), 0);
        check_eq(uapi16_file_object_set_inode_flags(file, FLAGS(NODUMP_FL, 0)), 0);
        check_eq(uapi16_file_object_set_read_only(file, UAPI16_READ_ONLY_NO), 0);
        check_eq(uapi16_file_object_set_fs_label(refused, "label"), 0);
        w = open_writer(o);
        check_eq(uapi16_manifest_writer_add_object(w, refused, &error), -EBADMSG);
        check_eq(uapi16_manifest_writer_add_object(w, counted, NULL), 0);
        check_eq(uapi16_manifest_writer_finish(w, &report, NULL), 0);
        shared.file = file;
        shared.report = report;
        shared.error = error;
        check_eq(pthread_barrier_init(&shared.start, NULL, READERS), 0);
        for (size_t i = 0; i < READERS; i++)
                check_eq(pthread_create(&readers[i], NULL, read_shared, &shared), 0);
        for (size_t i = 0; i < READERS; i++)
                check_eq(pthread_join(readers[i], NULL), 0);
        check_eq(pthread_barrier_destroy(&shared.start), 0);
}

/*
 * A file object stores what it is given and gives it back: every setter
 * with its getter. A getter of a number the object does not have fails
 * with -ENODATA and stores nothing, and one of a string returns NULL. The
 * object keeps a copy of what it is given, and says which features its
 * fields are of.
 */
static void test_file_objects(void) {
        static const uint32_t types[] = { S_IFREG, S_IFDIR, S_IFLNK, S_IFIFO, S_IFCHR, S_IFBLK, S_IFSOCK };
        static const uint32_t no_types[] = { 0, 0777, S_IFMT, S_IFMT | 0644 };
        static const struct {
                uint32_t flag;
                uapi16_feature_t feature;
        } inode_flags[] = {
                { APPEND_FL, UAPI16_FEATURE_FLAG_APPEND_ONLY },
                { IMMUTABLE_FL, UAPI16_FEATURE_FLAG_IMMUTABLE },
                { NOATIME_FL, UAPI16_FEATURE_FLAG_NO_ATIME },
                { NOCOW_FL, UAPI16_FEATURE_FLAG_NO_COW },
                { NODUMP_FL, UAPI16_FEATURE_FLAG_NO_DUMP },
        }, dos_attributes[] = {
                { DOS_HIDDEN, UAPI16_FEATURE_FLAG_HIDDEN },
                { DOS_SYSTEM, UAPI16_FEATURE_FLAG_SYSTEM },
                { DOS_ARCHIVE, UAPI16_FEATURE_FLAG_ARCHIVE },
        };
        static const char target[] = { 't', 'o', 0, '/', (char) 0xff };
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *o = NULL, *none = NULL, *other = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        uapi16_sha256_digest_t hash, read_hash = { .bytes = { 0 } };
        uapi16_uuid_t uuid = { .bytes = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 } };
        uapi16_uuid_t read_uuid = { .bytes = { 0 } };
        char text[] = "copied", bytes[] = { 'b', 0, 'c' };
        const char *name, *user, *group, *label, *xattr_name = NULL;
        _cleanup_(uapi16_contents_object_freep) uapi16_contents_object *contents = NULL, *first = NULL, *second = NULL;
        const uapi16_contents_object *lent = NULL, *again = NULL;
        features_t features = features_none();
        uint64_t number = 77, offset = 77;
        uapi16_inode_token_t token = 77;
        uint32_t small = 77;
        uapi16_flags_t flags = FLAGS(77, 77);
        uapi16_xattr_t xattr;
        uapi16_read_only_t read_only = 77;
        size_t count = 77, size = 77;
        const void *value = NULL;

        /* A new object is a regular file that says nothing else. A getter
         * of a field it does not have fails with -ENODATA, and stores
         * nothing. */
        check_eq(uapi16_file_object_new("dir/file", &o, &e), 0);
        check(o && !e);
        check_eq(uapi16_file_object_name(o, &name), 0);
        check_str(name, "dir/file");
        check_eq(type_of(o), S_IFREG);
        check_stated(o, features_none());
        user = NULL;
        check_eq(uapi16_file_object_user_name(o, &user), -ENODATA);
        check_eq(uapi16_file_object_group_name(o, &user), -ENODATA);
        check_eq(uapi16_file_object_fs_label(o, &user), -ENODATA);
        check_eq(uapi16_file_object_read_only(o, &read_only), -ENODATA);
        check_eq(uapi16_file_object_symlink_target(o, &value, &size), -ENODATA);
        check(!user && read_only == 77 && !value && size == 77);
        check(!uapi16_file_object_is_dos_read_only(o));
        check_eq(uapi16_file_object_check_validity(o, 0, &e), 0);
        check_eq(uapi16_file_object_check_validity(o, UINT64_MAX, NULL), 0);

        /* It needs a name, and a pointer to be stored in. */
        check_misuse(uapi16_file_object_new(NULL, &none, &e), &e, EINVAL);
        check_misuse(uapi16_file_object_new("x", NULL, &e), &e, EINVAL);
        check_eq(uapi16_file_object_new(NULL, &none, NULL), -EINVAL);
        check_eq(uapi16_file_object_new("x", NULL, NULL), -EINVAL);
        check(!none);

        /* The name: the object keeps its own copy, and hands out a string
         * that stays until the name is set again. */
        check_eq(uapi16_file_object_set_name(o, text, &e), 0);
        text[0] = 'C';
        name = name_of(o);
        check_str(name, "copied");
        check_eq(uapi16_file_object_set_uid(o, 0), 0);
        check_str(name, "copied");
        check_eq(uapi16_file_object_set_name(o, "dir/file", NULL), 0);
        check_str(name_of(o), "dir/file");
        check_misuse(uapi16_file_object_set_name(NULL, "x", &e), &e, EINVAL);
        check_misuse(uapi16_file_object_set_name(o, NULL, &e), &e, EINVAL);
        check_str(name_of(o), "dir/file");
        name = NULL;
        check_eq(uapi16_file_object_name(NULL, &name), -EINVAL);
        check_eq(uapi16_file_object_name(o, NULL), -EINVAL);
        check(!name);
        features = WITH(features, UAPI16_FEATURE_UID);

        /* The type, as the bits of the file type in an st_mode. The other
         * bits are not read, and bits that are no type are refused. */
        for (size_t i = 0; i < ELEMENTSOF(types); i++) {
                check_eq(uapi16_file_object_set_type(o, types[i] | 0755), 0);
                check_eq(type_of(o), types[i]);
        }
        for (size_t i = 0; i < ELEMENTSOF(no_types); i++) {
                check_eq(uapi16_file_object_set_type(o, no_types[i]), -EINVAL);
                check_eq(type_of(o), S_IFSOCK);
        }
        check_eq(uapi16_file_object_set_type(o, S_IFREG), 0);
        check_eq(uapi16_file_object_set_type(NULL, S_IFREG), -EINVAL);
        check_eq(uapi16_file_object_type(NULL, &small), -EINVAL);
        check_eq(uapi16_file_object_type(o, NULL), -EINVAL);
        check_eq(small, 77);

        /* The access mode: the permission bits with the set-user-ID, the
         * set-group-ID and the sticky bit. The bits of the file type are
         * not read, and don't change the type. */
        check_eq(uapi16_file_object_mode(o, &small), -ENODATA);
        check_eq(small, 77);
        check_eq(uapi16_file_object_set_mode(o, S_IFDIR | 04755), 0);
        check_eq(uapi16_file_object_mode(o, &small), 0);
        check_eq(small, 04755);
        check_eq(type_of(o), S_IFREG);
        check_eq(uapi16_file_object_set_mode(o, 07777), 0);
        check_eq(uapi16_file_object_mode(o, &small), 0);
        check_eq(small, 07777);
        check_eq(uapi16_file_object_set_mode(o, 0), 0);
        check_eq(uapi16_file_object_mode(o, &small), 0);
        check_eq(small, 0);
        /* A bit that is neither is refused, and the mode stays. */
        check_eq(uapi16_file_object_set_mode(o, (S_IFMT | 07777) + 1), -EINVAL);
        check_eq(uapi16_file_object_set_mode(o, ~(uint32_t) S_IFMT), -EINVAL);
        check_eq(uapi16_file_object_mode(o, &small), 0);
        check_eq(small, 0);
        /* UAPI16_MODE_NONE takes the mode away. */
        check_eq(uapi16_file_object_set_mode(o, UAPI16_MODE_NONE), 0);
        check_eq(uapi16_file_object_mode(o, &small), -ENODATA);
        check_stated(o, features);
        check_eq(uapi16_file_object_set_mode(o, 0), 0);
        check_eq(uapi16_file_object_set_mode(NULL, 0644), -EINVAL);
        check_eq(uapi16_file_object_mode(NULL, &small), -EINVAL);
        check_eq(uapi16_file_object_mode(o, NULL), -EINVAL);
        features = WITH(features, UAPI16_FEATURE_MODE);
        check_stated(o, features);

        /* The owner, by its IDs. The object had its user ID from above. */
        small = 77;
        check_eq(uapi16_file_object_uid(o, &small), 0);
        check_eq(small, 0);
        check_eq(uapi16_file_object_set_uid(o, UINT32_MAX - 1), 0);
        check_eq(uapi16_file_object_uid(o, &small), 0);
        check_eq(small, UINT32_MAX - 1);
        /* UAPI16_ID_NONE takes the ID away. */
        check_eq(uapi16_file_object_set_uid(o, UAPI16_ID_NONE), 0);
        check_eq(uapi16_file_object_uid(o, &small), -ENODATA);
        check_eq(small, UINT32_MAX - 1);
        check_stated(o, features_without(features, UAPI16_FEATURE_UID));
        check_eq(uapi16_file_object_set_uid(o, UINT32_MAX - 1), 0);
        check_eq(uapi16_file_object_set_uid(NULL, 1), -EINVAL);
        check_eq(uapi16_file_object_uid(NULL, &small), -EINVAL);
        check_eq(uapi16_file_object_uid(o, NULL), -EINVAL);
        small = 77;
        check_eq(uapi16_file_object_gid(o, &small), -ENODATA);
        check_eq(small, 77);
        check_eq(uapi16_file_object_set_gid(o, 1000), 0);
        check_eq(uapi16_file_object_gid(o, &small), 0);
        check_eq(small, 1000);
        check_eq(uapi16_file_object_set_gid(o, UAPI16_ID_NONE), 0);
        check_eq(uapi16_file_object_gid(o, &small), -ENODATA);
        check_stated(o, features);
        check_eq(uapi16_file_object_set_gid(o, 1000), 0);
        check_eq(uapi16_file_object_set_gid(NULL, 1), -EINVAL);
        check_eq(uapi16_file_object_gid(NULL, &small), -EINVAL);
        check_eq(uapi16_file_object_gid(o, NULL), -EINVAL);
        features = WITH(features, UAPI16_FEATURE_GID);
        check_stated(o, features);

        /* The owner, by its names. A string that is handed out belongs to
         * the object and stays while other fields change. */
        check(!user_name_of(o));
        check(!group_name_of(o));
        text[0] = 'c';
        check_eq(uapi16_file_object_set_user_name(o, text), 0);
        check_eq(uapi16_file_object_set_group_name(o, text), 0);
        text[0] = 'C';
        user = user_name_of(o);
        group = group_name_of(o);
        check_str(user, "copied");
        check_str(group, "copied");
        check_eq(uapi16_file_object_set_group_name(o, "group"), 0);
        check_str(user, "copied");
        check_str(group_name_of(o), "group");
        /* A string lives until its field is set again: the one that
         * uapi16_file_object_group_name() handed out before is gone now,
         * and is not read here. The address sanitizer would say so. A
         * string stays where it is while other fields are set, which the
         * line above checks. */
        check_eq(uapi16_file_object_set_user_name(o, "user"), 0);
        check_str(user_name_of(o), "user");
        check_eq(uapi16_file_object_set_user_name(NULL, "user"), -EINVAL);
        check_eq(uapi16_file_object_set_group_name(NULL, "group"), -EINVAL);
        check_str(user_name_of(o), "user");
        check_str(group_name_of(o), "group");
        /* NULL takes a name away. */
        check_eq(uapi16_file_object_set_user_name(o, NULL), 0);
        check_eq(uapi16_file_object_set_group_name(o, NULL), 0);
        check(!user_name_of(o));
        check(!group_name_of(o));
        check_stated(o, features);
        check_eq(uapi16_file_object_set_user_name(o, "user"), 0);
        check_eq(uapi16_file_object_set_group_name(o, "group"), 0);
        user = group = NULL;
        check_eq(uapi16_file_object_user_name(NULL, &user), -EINVAL);
        check_eq(uapi16_file_object_group_name(NULL, &group), -EINVAL);
        check_eq(uapi16_file_object_user_name(o, NULL), -EINVAL);
        check_eq(uapi16_file_object_group_name(o, NULL), -EINVAL);
        check(!user && !group);
        features = WITH(features, UAPI16_FEATURE_USER_NAME, UAPI16_FEATURE_GROUP_NAME);
        check_stated(o, features);

        /* The modification time and the size, which are any number but
         * the one that takes them away. */
        check_eq(uapi16_file_object_mtime_nsec(o, &number), -ENODATA);
        check_eq(number, 77);
        check_eq(uapi16_file_object_set_mtime_nsec(o, 0), 0);
        check_eq(uapi16_file_object_mtime_nsec(o, &number), 0);
        check_eq(number, 0);
        check_eq(uapi16_file_object_set_mtime_nsec(o, UINT64_MAX - 1), 0);
        check_eq(uapi16_file_object_mtime_nsec(o, &number), 0);
        check_eq(number, UINT64_MAX - 1);
        check_eq(uapi16_file_object_set_mtime_nsec(o, UAPI16_TIME_NONE), 0);
        check_eq(uapi16_file_object_mtime_nsec(o, &number), -ENODATA);
        check_eq(number, UINT64_MAX - 1);
        check_stated(o, features);
        check_eq(uapi16_file_object_set_mtime_nsec(o, UINT64_MAX - 1), 0);
        check_eq(uapi16_file_object_set_mtime_nsec(NULL, 1), -EINVAL);
        check_eq(uapi16_file_object_mtime_nsec(NULL, &number), -EINVAL);
        check_eq(uapi16_file_object_mtime_nsec(o, NULL), -EINVAL);
        number = 77;
        check_eq(uapi16_file_object_size(o, &number), -ENODATA);
        check_eq(number, 77);
        check_eq(uapi16_file_object_set_size(o, 0), 0);
        check_eq(uapi16_file_object_size(o, &number), 0);
        check_eq(number, 0);
        check_eq(uapi16_file_object_set_size(o, UINT64_MAX - 1), 0);
        check_eq(uapi16_file_object_size(o, &number), 0);
        check_eq(number, UINT64_MAX - 1);
        /* UAPI16_SIZE_NONE takes the size away, and its feature with it. */
        check_eq(uapi16_file_object_set_size(o, UAPI16_SIZE_NONE), 0);
        number = 77;
        check_eq(uapi16_file_object_size(o, &number), -ENODATA);
        check_eq(number, 77);
        check_stated(o, WITH(features, UAPI16_FEATURE_MTIME));
        check_eq(uapi16_file_object_set_size(o, UINT64_MAX - 1), 0);
        check_eq(uapi16_file_object_set_size(NULL, 1), -EINVAL);
        check_eq(uapi16_file_object_size(NULL, &number), -EINVAL);
        check_eq(uapi16_file_object_size(o, NULL), -EINVAL);
        features = WITH(features, UAPI16_FEATURE_MTIME, UAPI16_FEATURE_SIZE);
        check_stated(o, features);

        /* The hash, of which the object keeps a copy. */
        unhex(SHA256_OF_HELLO, &hash);
        check_eq(uapi16_file_object_sha256(o, &read_hash), -ENODATA);
        check_eq(read_hash.bytes[0], 0);
        check_eq(uapi16_file_object_set_sha256(o, &hash), 0);
        memset(&hash, 0, sizeof(hash));
        check_eq(uapi16_file_object_sha256(o, &read_hash), 0);
        check_hash(&read_hash, SHA256_OF_HELLO);
        check_eq(uapi16_file_object_set_sha256(NULL, &hash), -EINVAL);
        check_eq(uapi16_file_object_sha256(NULL, &read_hash), -EINVAL);
        check_eq(uapi16_file_object_sha256(o, NULL), -EINVAL);
        memset(&read_hash, 0, sizeof(read_hash));
        check_eq(uapi16_file_object_sha256(o, &read_hash), 0);
        check_hash(&read_hash, SHA256_OF_HELLO);
        features = WITH(features, UAPI16_FEATURE_SHA256);
        check_stated(o, features);
        /* NULL takes the hash away. */
        check_eq(uapi16_file_object_set_sha256(o, NULL), 0);
        check_eq(uapi16_file_object_sha256(o, &read_hash), -ENODATA);
        check_stated(o, features_without(features, UAPI16_FEATURE_SHA256));
        unhex(SHA256_OF_HELLO, &hash);
        check_eq(uapi16_file_object_set_sha256(o, &hash), 0);
        check_stated(o, features);

        /* The device numbers, each on its own. */
        number = 77;
        check_eq(uapi16_file_object_major(o, &number), -ENODATA);
        check_eq(uapi16_file_object_minor(o, &number), -ENODATA);
        check_eq(number, 77);
        check_eq(uapi16_file_object_set_major(o, 8), 0);
        check_eq(uapi16_file_object_major(o, &number), 0);
        check_eq(number, 8);
        check_eq(uapi16_file_object_minor(o, &number), -ENODATA);
        check_eq(number, 8);
        features = WITH(features, UAPI16_FEATURE_DEVICE);
        check_stated(o, features);
        check_eq(uapi16_file_object_set_minor(o, UINT64_MAX - 1), 0);
        check_eq(uapi16_file_object_minor(o, &number), 0);
        check_eq(number, UINT64_MAX - 1);
        /* UAPI16_DEVICE_NONE takes each away, and the feature goes with
         * the last one. */
        check_eq(uapi16_file_object_set_major(o, UAPI16_DEVICE_NONE), 0);
        check_eq(uapi16_file_object_major(o, &number), -ENODATA);
        check_stated(o, features);
        check_eq(uapi16_file_object_set_minor(o, UAPI16_DEVICE_NONE), 0);
        check_eq(uapi16_file_object_minor(o, &number), -ENODATA);
        check_stated(o, features_without(features, UAPI16_FEATURE_DEVICE));
        check_eq(uapi16_file_object_set_major(o, 8), 0);
        check_eq(uapi16_file_object_set_minor(o, UINT64_MAX - 1), 0);
        check_eq(uapi16_file_object_set_major(NULL, 1), -EINVAL);
        check_eq(uapi16_file_object_set_minor(NULL, 1), -EINVAL);
        check_eq(uapi16_file_object_major(NULL, &number), -EINVAL);
        check_eq(uapi16_file_object_minor(NULL, &number), -EINVAL);
        check_eq(uapi16_file_object_major(o, NULL), -EINVAL);
        check_eq(uapi16_file_object_minor(o, NULL), -EINVAL);
        check_stated(o, features);

        /* The token of the names of one file: any number but 0, and
         * UAPI16_INODE_TOKEN_NONE takes the token away. Without one there
         * is nothing to get. */
        check_eq(uapi16_file_object_inode_token(o, &token), -ENODATA);
        check_eq(token, 77);
        check_eq(uapi16_file_object_set_inode_token(o, UINT64_MAX), 0);
        check_eq(uapi16_file_object_inode_token(o, &token), 0);
        check_eq(token, UINT64_MAX);
        check_stated(o, WITH(features, UAPI16_FEATURE_HARDLINK));
        check_eq(uapi16_file_object_set_inode_token(o, UAPI16_INODE_TOKEN_NONE), 0);
        token = 77;
        check_eq(uapi16_file_object_inode_token(o, &token), -ENODATA);
        check_eq(token, 77);
        check_stated(o, features);
        check_eq(uapi16_file_object_set_inode_token(o, 1), 0);
        check_eq(uapi16_file_object_inode_token(o, &token), 0);
        check_eq(token, 1);
        check_eq(uapi16_file_object_set_inode_token(NULL, 1), -EINVAL);
        check_eq(uapi16_file_object_inode_token(NULL, &token), -EINVAL);
        check_eq(uapi16_file_object_inode_token(o, NULL), -EINVAL);
        features = WITH(features, UAPI16_FEATURE_HARDLINK);
        check_stated(o, features);

        /* The extended attributes: none said, then listed and none there,
         * then some, which are read in the order of their names. One that
         * is added again gets the new value. */
        check_eq(uapi16_file_object_user_xattrs(o, &count), -ENODATA);
        check_eq(count, 77);
        check_eq(user_xattr_of(o, 0, &xattr_name, &value, &size), -EINVAL);
        check_stated(o, features);
        check_eq(uapi16_file_object_set_user_xattrs(o, no_xattrs, 0), 0);
        check_eq(uapi16_file_object_user_xattrs(o, &count), 0);
        check_eq(count, 0);
        check_eq(user_xattr_of(o, 0, &xattr_name, &value, &size), -EINVAL);
        features = WITH(features, UAPI16_FEATURE_USER_XATTR);
        check_stated(o, features);
        text[0] = 'c';
        check_eq(uapi16_file_object_add_user_xattr(o, "c", "three", 5), 0);
        check_eq(uapi16_file_object_add_user_xattr(o, "a", NULL, 0), 0);
        check_eq(uapi16_file_object_add_user_xattr(o, text, bytes, sizeof(bytes)), 0);
        check_eq(uapi16_file_object_add_user_xattr(o, "b", "two", 3), 0);
        check_eq(uapi16_file_object_add_user_xattr(o, "c", unreadable(), 0), 0);
        check_eq(uapi16_file_object_add_user_xattr(o, "b", bytes, sizeof(bytes)), 0);
        text[0] = 'C';
        bytes[0] = 'B';
        check_eq(uapi16_file_object_user_xattrs(o, &count), 0);
        check_eq(count, 4);
        check_eq(user_xattr_of(o, 0, &xattr_name, &value, &size), 0);
        check_str(xattr_name, "a");
        check_eq(size, 0);
        check_eq(user_xattr_of(o, 1, &xattr_name, &value, &size), 0);
        check_str(xattr_name, "b");
        check_same(value, size, "b\0c", 3);
        check_eq(user_xattr_of(o, 2, &xattr_name, &value, &size), 0);
        check_str(xattr_name, "c");
        check_eq(size, 0);
        check_eq(user_xattr_of(o, 3, &xattr_name, &value, &size), 0);
        check_str(xattr_name, "copied");
        check_same(value, size, "b\0c", 3);
        /* An attribute comes as a whole, and what was handed out stays
         * while the object is only read. */
        check_eq(uapi16_file_object_user_xattr(o, 1, &xattr), 0);
        check_str(xattr.name, "b");
        check_same(xattr.value, xattr.size, "b\0c", 3);
        check_str(xattr_name, "copied");
        check_same(value, 3, "b\0c", 3);
        /* An attribute beyond the last one stores nothing, and it needs a
         * pointer to be stored in. */
        xattr_name = NULL;
        value = NULL;
        size = 77;
        xattr = (uapi16_xattr_t) { .name = NULL, .value = NULL, .size = 77 };
        check_eq(user_xattr_of(o, 4, &xattr_name, &value, &size), -EINVAL);
        check_eq(user_xattr_of(o, SIZE_MAX, &xattr_name, &value, &size), -EINVAL);
        check_eq(uapi16_file_object_user_xattr(o, 4, &xattr), -EINVAL);
        check_eq(uapi16_file_object_user_xattr(o, 0, NULL), -EINVAL);
        check(!xattr_name && !value && size == 77);
        check(!xattr.name && !xattr.value && xattr.size == 77);
        check_eq(uapi16_file_object_add_user_xattr(o, NULL, "v", 1), -EINVAL);
        check_eq(uapi16_file_object_add_user_xattr(o, "d", NULL, 1), -EINVAL);
        check_eq(uapi16_file_object_add_user_xattr(NULL, "d", "v", 1), -EINVAL);
        check_eq(uapi16_file_object_set_user_xattrs(NULL, no_xattrs, 0), -EINVAL);
        check_eq(uapi16_file_object_user_xattrs(NULL, &count), -EINVAL);
        check_eq(uapi16_file_object_user_xattrs(o, NULL), -EINVAL);
        check_eq(user_xattr_of(NULL, 0, &xattr_name, &value, &size), -EINVAL);
        check_eq(uapi16_file_object_user_xattrs(o, &count), 0);
        check_eq(count, 4);
        /* Listing them again lists none, and an attribute that is added to
         * an object that said nothing makes it list its attributes. */
        check_eq(uapi16_file_object_set_user_xattrs(o, no_xattrs, 0), 0);
        check_eq(uapi16_file_object_user_xattrs(o, &count), 0);
        check_eq(count, 0);
        check_eq(user_xattr_of(o, 0, &xattr_name, &value, &size), -EINVAL);
        check(!xattr_name && !value && size == 77);
        check_stated(o, features);
        check_eq(uapi16_file_object_new("other", &other, &e), 0);
        check_eq(uapi16_file_object_add_user_xattr(other, "only", "1", 1), 0);
        check_eq(uapi16_file_object_user_xattrs(other, &count), 0);
        check_eq(count, 1);
        check_stated(other, FEATURES(UAPI16_FEATURE_USER_XATTR));
        check_eq(uapi16_file_object_user_xattrs(o, &count), 0);
        check_eq(count, 0);

        /* Whether the file is read-only: three answers, and no other. */
        check_eq(read_only_of(o), UAPI16_READ_ONLY_UNSTATED);
        check_eq(uapi16_file_object_set_read_only(o, UAPI16_READ_ONLY_YES), 0);
        check_eq(read_only_of(o), UAPI16_READ_ONLY_YES);
        check_stated(o, WITH(features, UAPI16_FEATURE_READ_ONLY));
        check_eq(uapi16_file_object_set_read_only(o, 3), -EINVAL);
        check_eq(uapi16_file_object_set_read_only(o, UINT64_MAX), -EINVAL);
        check_eq(read_only_of(o), UAPI16_READ_ONLY_YES);
        check_eq(uapi16_file_object_set_read_only(o, UAPI16_READ_ONLY_UNSTATED), 0);
        check_eq(read_only_of(o), UAPI16_READ_ONLY_UNSTATED);
        check_stated(o, features);
        check_eq(uapi16_file_object_set_read_only(o, UAPI16_READ_ONLY_NO), 0);
        check_eq(read_only_of(o), UAPI16_READ_ONLY_NO);
        check_eq(uapi16_file_object_set_read_only(NULL, UAPI16_READ_ONLY_YES), -EINVAL);
        read_only = 77;
        check_eq(uapi16_file_object_read_only(NULL, &read_only), -EINVAL);
        check_eq(uapi16_file_object_read_only(o, NULL), -EINVAL);
        check_eq(read_only, 77);
        features = WITH(features, UAPI16_FEATURE_READ_ONLY);
        check_stated(o, features);

        /* Whether the file gets the read-only attribute of DOS: what
         * readOnly says, and where the object doesn't say, whether its mode
         * lets nobody write, as the specification has it. The object has
         * the mode 0 now. NULL is not read-only. */
        check(!uapi16_file_object_is_dos_read_only(o));
        check_eq(uapi16_file_object_set_read_only(o, UAPI16_READ_ONLY_UNSTATED), 0);
        check(uapi16_file_object_is_dos_read_only(o));
        check_eq(uapi16_file_object_set_mode(o, 0200), 0);
        check(!uapi16_file_object_is_dos_read_only(o));
        check_eq(uapi16_file_object_set_mode(o, 0555), 0);
        check(uapi16_file_object_is_dos_read_only(o));
        check_eq(uapi16_file_object_set_read_only(o, UAPI16_READ_ONLY_NO), 0);
        check(!uapi16_file_object_is_dos_read_only(o));
        check_eq(uapi16_file_object_set_mode(o, 0777), 0);
        check_eq(uapi16_file_object_set_read_only(o, UAPI16_READ_ONLY_YES), 0);
        check(uapi16_file_object_is_dos_read_only(o));
        check(!uapi16_file_object_is_dos_read_only(NULL));
        check_eq(uapi16_file_object_set_mode(o, 0), 0);
        check_eq(uapi16_file_object_set_read_only(o, UAPI16_READ_ONLY_NO), 0);
        check_stated(o, features);

        /* The Linux inode flags, with the bits of the kernel: the flags the
         * object says something about, and those of them that are set. A
         * flag that is not stated is taken away, and the bits of `set` that
         * are not stated are not read. A bit of `stated` that is no flag of
         * a manifest can be one of a later library: it fails, and changes
         * nothing. */
        check_eq(uapi16_file_object_inode_flags(o, &flags), 0);
        check_eq(flags.stated, 0);
        check_eq(flags.set, 0);
        for (size_t i = 0; i < ELEMENTSOF(inode_flags); i++) {
                uint32_t flag = inode_flags[i].flag;

                check_eq(uapi16_file_object_set_inode_flags(o, FLAGS(flag, UINT64_MAX)), 0);
                check_eq(uapi16_file_object_inode_flags(o, &flags), 0);
                check_eq(flags.stated, flag);
                check_eq(flags.set, flag);
                check_stated(o, WITH(features, inode_flags[i].feature));
                check_eq(uapi16_file_object_set_inode_flags(o, FLAGS(flag | SYNC_FL, 0)), -EOPNOTSUPP);
                check_eq(uapi16_file_object_inode_flags(o, &flags), 0);
                check_eq(flags.stated, flag);
                check_eq(flags.set, flag);
                /* A flag that is stated and not set is a field as well. */
                check_eq(uapi16_file_object_set_inode_flags(o, FLAGS(flag, 0)), 0);
                check_eq(uapi16_file_object_inode_flags(o, &flags), 0);
                check_eq(flags.stated, flag);
                check_eq(flags.set, 0);
                check_stated(o, WITH(features, inode_flags[i].feature));
        }
        check_eq(uapi16_file_object_set_inode_flags(o, FLAGS(0, UINT64_MAX)), 0);
        check_eq(uapi16_file_object_inode_flags(o, &flags), 0);
        check_eq(flags.stated, 0);
        check_eq(flags.set, 0);
        check_stated(o, features);
        /* A flag past the int of FS_IOC_GETFLAGS is no flag of any library,
         * and fails for that before a flag of a later library does. */
        check_eq(uapi16_file_object_set_inode_flags(o, FLAGS(UINT32_MAX, APPEND_FL | NOCOW_FL | SYNC_FL)),
                 -EOPNOTSUPP);
        check_eq(uapi16_file_object_set_inode_flags(o, FLAGS(UINT64_MAX, APPEND_FL | NOCOW_FL | SYNC_FL)), -EINVAL);
        check_eq(uapi16_file_object_set_inode_flags(o, FLAGS(UINT64_C(1) << 32, 0)), -EINVAL);
        check_eq(uapi16_file_object_inode_flags(o, &flags), 0);
        check_eq(flags.stated, 0);
        check_eq(flags.set, 0);
        check_eq(uapi16_file_object_set_inode_flags(o, FLAGS(INODE_FLAGS, APPEND_FL | NOCOW_FL | SYNC_FL)), 0);
        check_eq(uapi16_file_object_inode_flags(o, &flags), 0);
        check_eq(flags.stated, INODE_FLAGS);
        check_eq(flags.set, APPEND_FL | NOCOW_FL);
        /* The flags need a pointer to be stored in, and a call that is not
         * valid stores nothing. */
        flags = FLAGS(77, 77);
        check_eq(uapi16_file_object_inode_flags(o, NULL), -EINVAL);
        check_eq(uapi16_file_object_set_inode_flags(NULL, FLAGS(0, 0)), -EINVAL);
        check_eq(uapi16_file_object_inode_flags(NULL, &flags), -EINVAL);
        check_eq(flags.stated, 77);
        check_eq(flags.set, 77);
        for (size_t i = 0; i < ELEMENTSOF(inode_flags); i++)
                features = WITH(features, inode_flags[i].feature);
        check_stated(o, features);

        /* The DOS attributes hidden, system and archive, with the bits of
         * a directory entry of FAT, the same way. The read-only attribute
         * in `stated` is no valid one, since it has a setter of its own,
         * and neither are the bits for the kind of an entry and those past
         * its byte. Each fails for that before a bit of a later library
         * does. */
        check_eq(uapi16_file_object_dos_attributes(o, &flags), 0);
        check_eq(flags.stated, 0);
        check_eq(flags.set, 0);
        for (size_t i = 0; i < ELEMENTSOF(dos_attributes); i++) {
                uint32_t attribute = dos_attributes[i].flag;

                check_eq(uapi16_file_object_set_dos_attributes(o, FLAGS(attribute, UINT64_MAX)), 0);
                check_eq(uapi16_file_object_dos_attributes(o, &flags), 0);
                check_eq(flags.stated, attribute);
                check_eq(flags.set, attribute);
                check_stated(o, WITH(features, dos_attributes[i].feature));
                check_eq(uapi16_file_object_set_dos_attributes(o, FLAGS(attribute | DOS_READ_ONLY, 0)), -EINVAL);
                check_eq(uapi16_file_object_set_dos_attributes(o, FLAGS(attribute | DOS_UNUSED, 0)), -EOPNOTSUPP);
                check_eq(uapi16_file_object_set_dos_attributes(o, FLAGS(attribute | DOS_UNUSED | DOS_DIRECTORY, 0)),
                         -EINVAL);
                check_eq(uapi16_file_object_set_dos_attributes(o, FLAGS(attribute | DOS_VOLUME, 0)), -EINVAL);
                check_eq(uapi16_file_object_dos_attributes(o, &flags), 0);
                check_eq(flags.stated, attribute);
                check_eq(flags.set, attribute);
                check_eq(uapi16_file_object_set_dos_attributes(o, FLAGS(attribute, 0)), 0);
                check_eq(uapi16_file_object_dos_attributes(o, &flags), 0);
                check_eq(flags.stated, attribute);
                check_eq(flags.set, 0);
                check_stated(o, WITH(features, dos_attributes[i].feature));
        }
        check_eq(uapi16_file_object_set_dos_attributes(o, FLAGS(0, UINT64_MAX)), 0);
        check_eq(uapi16_file_object_dos_attributes(o, &flags), 0);
        check_eq(flags.stated, 0);
        check_eq(flags.set, 0);
        check_stated(o, features);
        check_eq(uapi16_file_object_set_dos_attributes(o, FLAGS(UINT64_MAX, DOS_ARCHIVE | DOS_DIRECTORY)), -EINVAL);
        check_eq(uapi16_file_object_set_dos_attributes(o, FLAGS(~(uint64_t) DOS_READ_ONLY, 0)), -EINVAL);
        check_eq(uapi16_file_object_set_dos_attributes(o, FLAGS(UINT64_C(0x100), 0)), -EINVAL);
        check_eq(uapi16_file_object_set_dos_attributes(o, FLAGS(DOS_ATTRIBUTES | DOS_UNUSED, 0)), -EOPNOTSUPP);
        check_eq(uapi16_file_object_dos_attributes(o, &flags), 0);
        check_eq(flags.stated, 0);
        check_eq(flags.set, 0);
        check_eq(uapi16_file_object_set_dos_attributes(o, FLAGS(DOS_ATTRIBUTES, DOS_ARCHIVE | DOS_DIRECTORY)), 0);
        check_eq(uapi16_file_object_dos_attributes(o, &flags), 0);
        check_eq(flags.stated, DOS_ATTRIBUTES);
        check_eq(flags.set, DOS_ARCHIVE);
        flags = FLAGS(77, 77);
        check_eq(uapi16_file_object_dos_attributes(o, NULL), -EINVAL);
        check_eq(uapi16_file_object_set_dos_attributes(NULL, FLAGS(0, 0)), -EINVAL);
        check_eq(uapi16_file_object_dos_attributes(NULL, &flags), -EINVAL);
        check_eq(flags.stated, 77);
        check_eq(flags.set, 77);
        /* The read-only attribute of DOS is the one field for both. */
        check_eq(read_only_of(o), UAPI16_READ_ONLY_NO);
        for (size_t i = 0; i < ELEMENTSOF(dos_attributes); i++)
                features = WITH(features, dos_attributes[i].feature);
        check_stated(o, features);

        /* Where the data is. That of a regular file is in the file of its
         * name next to the manifest, unless a contents object names
         * another place. */
        count = size = 77;
        check_eq(source_kind_of(o), UAPI16_SOURCE_KIND_FILE);
        check(!literal_of(o, &size));
        check_eq(size, 0);
        check(!literal_of(o, NULL));
        check_eq(uapi16_file_object_contents(o, &count), 0);
        check_eq(count, 0);
        check_eq(uapi16_file_object_contents_object(o, 0, &lent), -EINVAL);
        check(!lent);
        check_eq(set_contents_file(o, "blobs/1", &e), 0);
        check_eq(source_kind_of(o), UAPI16_SOURCE_KIND_FILE);
        check(!literal_of(o, &size));
        check_stated(o, features);
        check_contents_file(o, "blobs/1", 0);
        /* The object takes the contents objects it is given, one at a time,
         * in their order, and the caller has them no longer. */
        first = make_contents("blobs/2");
        second = make_contents("blobs/3");
        check_eq(uapi16_contents_object_set_offset(second, 5), 0);
        check_eq(uapi16_file_object_set_contents(o, NULL, 0), 0);
        check_eq(uapi16_file_object_add_contents_object(o, &first), 0);
        check(!first);
        check_eq(uapi16_file_object_add_contents_object(o, &second), 0);
        check(!second);
        check_eq(uapi16_file_object_contents(o, &count), 0);
        check_eq(count, 2);
        check_contents_file(o, "blobs/2", 0);
        /* It lends them, as they are the object's: each from one place,
         * which a call that changes another field leaves where it is. */
        check_eq(uapi16_file_object_contents_object(o, 1, &lent), 0);
        check_str(file_of(lent), "blobs/3");
        check_eq(uapi16_contents_object_offset(lent, &offset), 0);
        check_eq(offset, 5);
        check_eq(uapi16_file_object_set_mode(o, 0), 0);
        check_eq(uapi16_file_object_contents_object(o, 1, &again), 0);
        check(again == lent);
        offset = 77;
        check_eq(uapi16_contents_object_offset(lent, &offset), 0);
        check_eq(offset, 5);
        /* A call that is not valid changes nothing and stores nothing, and
         * the caller keeps what it handed over. */
        count = 77;
        first = make_contents("blobs/4");
        lent = NULL;
        check_eq(uapi16_file_object_contents_object(o, 2, &lent), -EINVAL);
        check_eq(uapi16_file_object_contents_object(o, SIZE_MAX, &lent), -EINVAL);
        check_eq(uapi16_file_object_contents_object(o, 0, NULL), -EINVAL);
        check_eq(uapi16_file_object_contents_object(NULL, 0, &lent), -EINVAL);
        check_eq(uapi16_file_object_contents(NULL, &count), -EINVAL);
        check_eq(uapi16_file_object_contents(o, NULL), -EINVAL);
        check_eq(uapi16_file_object_set_contents(NULL, &first, 1), -EINVAL);
        check_eq(uapi16_file_object_add_contents_object(NULL, &first), -EINVAL);
        check_eq(uapi16_file_object_add_contents_object(o, NULL), -EINVAL);
        check_eq(uapi16_file_object_add_contents_object(o, &second), -EINVAL);
        check(!lent && first && !second);
        check_str(file_of(first), "blobs/4");
        check_eq(count, 77);
        check_eq(uapi16_file_object_contents(o, &count), 0);
        check_eq(count, 2);
        check_contents_file(o, "blobs/2", 0);
        first = uapi16_contents_object_free(first);
        /* uapi16_file_object_set_contents() without a list takes them all
         * away, and taking away none is fine. */
        check_eq(uapi16_file_object_set_contents(o, NULL, 0), 0);
        check_eq(uapi16_file_object_contents(o, &count), 0);
        check_eq(count, 0);
        check_eq(uapi16_file_object_set_contents(o, NULL, 0), 0);
        check_eq(set_contents_file(o, "blobs/1", &e), 0);
        /* The contents objects stay with any features, as they belong to
         * none. */
        check_eq(retain_features(o, features), 0);
        check_contents_file(o, "blobs/1", 0);

        /* The target of a symbolic link is in the manifest: bytes, which
         * need not be text and of which the object keeps a copy. Only a
         * symbolic link has one, which is a field of the feature. A regular
         * file takes none: the data a manifest carries for it is a contents
         * object like any other, which is no target. */
        size = 77;
        value = NULL;
        check_eq(uapi16_file_object_set_symlink_target(o, target, sizeof(target)), -EINVAL);
        check_eq(uapi16_file_object_symlink_target(o, &value, &size), -ENODATA);
        check_eq(set_literal(o, target, sizeof(target)), 0);
        check_eq(uapi16_file_object_symlink_target(o, &value, &size), -ENODATA);
        check(!value && size == 77);
        check_eq(source_kind_of(o), UAPI16_SOURCE_KIND_LITERAL);
        check_stated(o, features);
        /* The size of a symbolic link is that of its target, which follows
         * from it while the object gives none. */
        check_eq(uapi16_file_object_set_size(o, UAPI16_SIZE_NONE), 0);
        features = features_without(features, UAPI16_FEATURE_SIZE);
        check_eq(uapi16_file_object_set_type(o, S_IFLNK), 0);
        features = WITH(features, UAPI16_FEATURE_SYMLINK);
        check_stated(o, features);
        value = symlink_target_of(o, &size);
        check_same(value, size, target, sizeof(target));
        memcpy(bytes, target, sizeof(bytes));
        check_eq(uapi16_file_object_set_symlink_target(o, bytes, sizeof(bytes)), 0);
        memset(bytes, 0, sizeof(bytes));
        /* The target is the one contents object, a literal, in place of
         * those the object had. Data that the manifest carries is in no
         * file. */
        check_eq(uapi16_file_object_contents(o, &count), 0);
        check_eq(count, 1);
        check_eq(uapi16_file_object_contents_object(o, 0, &lent), 0);
        check(!file_of(lent));
        value = contents_literal_of(lent, &size);
        check_same(value, size, target, 3);
        value = symlink_target_of(o, &size);
        check_same(value, size, target, 3);
        check_eq(uapi16_file_object_set_symlink_target(o, target, sizeof(target)), 0);
        value = symlink_target_of(o, &size);
        check_same(value, size, target, sizeof(target));
        check(symlink_target_of(o, NULL));
        check_stated(o, features);
        /* A call that is not valid changes nothing and stores nothing. */
        value = NULL;
        size = 77;
        check_eq(uapi16_file_object_set_symlink_target(NULL, target, sizeof(target)), -EINVAL);
        check_eq(uapi16_file_object_symlink_target(NULL, &value, &size), -EINVAL);
        check_eq(uapi16_file_object_symlink_target(o, NULL, &size), -EINVAL);
        check_eq(uapi16_file_object_symlink_target(o, &value, NULL), -EINVAL);
        check(!value && size == 77);
        value = symlink_target_of(o, &size);
        check_same(value, size, target, sizeof(target));
        /* A target of no bytes is one, and needs no bytes to read: any
         * pointer but NULL does with the size 0. NULL takes the target away
         * with the contents objects, whatever the size is. */
        check_eq(uapi16_file_object_set_symlink_target(o, unreadable(), 0), 0);
        size = 77;
        check(symlink_target_of(o, &size));
        check_eq(size, 0);
        check_eq(source_kind_of(o), UAPI16_SOURCE_KIND_LITERAL);
        check_stated(o, features);
        check_eq(uapi16_file_object_set_symlink_target(o, NULL, 1), 0);
        check(!symlink_target_of(o, &size));
        check_eq(source_kind_of(o), NO_SOURCE);
        check(!states(o, UAPI16_FEATURE_SYMLINK));
        check_eq(uapi16_file_object_set_symlink_target(o, NULL, 0), 0);
        check(!symlink_target_of(o, &size));
        check_eq(uapi16_file_object_set_symlink_target(o, unreadable(), 0), 0);
        check_eq(source_kind_of(o), UAPI16_SOURCE_KIND_LITERAL);
        check_stated(o, features);
        /* The target is the literal the manifest carries whole and as it
         * is: not a part of one, and not one in an encoding. */
        check_eq(uapi16_contents_object_new(&contents), 0);
        check_eq(uapi16_contents_object_set_literal(contents, "xto", 3), 0);
        check_eq(uapi16_contents_object_set_offset(contents, 1), 0);
        check_eq(uapi16_file_object_set_contents(o, &contents, 1), 0);
        check(!symlink_target_of(o, &size));
        check_eq(uapi16_contents_object_new(&contents), 0);
        check_eq(uapi16_contents_object_set_literal(contents, "gz", 2), 0);
        check_eq(uapi16_contents_object_set_encoding(contents, "gzip"), 0);
        check_eq(uapi16_file_object_add_contents_object(o, &contents), 0);
        check(!symlink_target_of(o, &size));
        check_eq(uapi16_contents_object_new(&contents), 0);
        check_eq(uapi16_contents_object_set_literal(contents, "to", 2), 0);
        check_eq(uapi16_file_object_add_contents_object(o, &contents), 0);
        value = symlink_target_of(o, &size);
        check_same(value, size, "to", 2);
        check_eq(uapi16_file_object_set_symlink_target(o, target, sizeof(target)), 0);
        /* Nor is a literal of another size than the object gives. */
        check_eq(uapi16_file_object_set_size(o, 2), 0);
        check(!symlink_target_of(o, &size));
        check_eq(uapi16_file_object_set_size(o, sizeof(target)), 0);
        features = WITH(features, UAPI16_FEATURE_SIZE);
        check_stated(o, features);
        value = symlink_target_of(o, &size);
        check_same(value, size, target, sizeof(target));
        /* What is neither a regular file nor a symbolic link with a target
         * has no data, and no object is no data. */
        check_eq(source_kind_of(other), UAPI16_SOURCE_KIND_FILE);
        for (size_t i = 0; i < ELEMENTSOF(types); i++) {
                check_eq(uapi16_file_object_set_type(other, types[i]), 0);
                check_eq(source_kind_of(other), types[i] == S_IFREG ? UAPI16_SOURCE_KIND_FILE : NO_SOURCE);
                check(!literal_of(other, &size));
        }

        /* The identity of the file system, which only the root has in a
         * manifest. A setter stores it on any object. */
        check(!fs_label_of(o));
        text[0] = 'c';
        check_eq(uapi16_file_object_set_fs_label(o, text), 0);
        text[0] = 'C';
        label = fs_label_of(o);
        check_str(label, "copied");
        check_eq(uapi16_file_object_set_fs_label(NULL, "label"), -EINVAL);
        check_eq(uapi16_file_object_fs_label(NULL, &user), -EINVAL);
        check_eq(uapi16_file_object_fs_label(o, NULL), -EINVAL);
        check_str(label, "copied");
        features = WITH(features, UAPI16_FEATURE_FS_LABEL);
        check_stated(o, features);
        /* NULL takes the label away. */
        check_eq(uapi16_file_object_set_fs_label(o, NULL), 0);
        check(!fs_label_of(o));
        check_stated(o, features_without(features, UAPI16_FEATURE_FS_LABEL));
        check_eq(uapi16_file_object_set_fs_label(o, "copied"), 0);
        check_stated(o, features);
        label = fs_label_of(o);
        check_eq(uapi16_file_object_fs_uuid(o, &read_uuid), -ENODATA);
        check_eq(read_uuid.bytes[0], 0);
        check_eq(uapi16_file_object_set_fs_uuid(o, &uuid), 0);
        memset(&uuid, 0, sizeof(uuid));
        check_eq(uapi16_file_object_fs_uuid(o, &read_uuid), 0);
        for (size_t i = 0; i < UAPI16_UUID_SIZE; i++)
                check_eq(read_uuid.bytes[i], i + 1);
        /* NULL takes the UUID away. */
        check_eq(uapi16_file_object_set_fs_uuid(o, NULL), 0);
        check_eq(uapi16_file_object_fs_uuid(o, &read_uuid), -ENODATA);
        check_stated(o, features);
        check_eq(uapi16_file_object_set_fs_uuid(o, &read_uuid), 0);
        check_eq(uapi16_file_object_set_fs_uuid(NULL, &uuid), -EINVAL);
        check_eq(uapi16_file_object_fs_uuid(NULL, &read_uuid), -EINVAL);
        check_eq(uapi16_file_object_fs_uuid(o, NULL), -EINVAL);
        features = WITH(features, UAPI16_FEATURE_FS_UUID);
        check_stated(o, features);
        small = 77;
        check_eq(uapi16_file_object_fat_serial(o, &small), -ENODATA);
        check_eq(small, 77);
        check_eq(uapi16_file_object_set_fat_serial(o, &(uint32_t) { 0x1234abcd }), 0);
        check_eq(uapi16_file_object_fat_serial(o, &small), 0);
        check_eq(small, 0x1234abcd);
        check_eq(uapi16_file_object_set_fat_serial(o, &(uint32_t) { 0 }), 0);
        check_eq(uapi16_file_object_fat_serial(o, &small), 0);
        check_eq(small, 0);
        /* Every number is a serial number, and NULL takes it away. */
        check_eq(uapi16_file_object_set_fat_serial(o, &(uint32_t) { UINT32_MAX }), 0);
        check_eq(uapi16_file_object_fat_serial(o, &small), 0);
        check_eq(small, UINT32_MAX);
        check_eq(uapi16_file_object_set_fat_serial(o, NULL), 0);
        check_eq(uapi16_file_object_fat_serial(o, &small), -ENODATA);
        check_stated(o, features);
        check_eq(uapi16_file_object_set_fat_serial(o, &(uint32_t) { 0 }), 0);
        check_eq(uapi16_file_object_set_fat_serial(NULL, &(uint32_t) { 1 }), -EINVAL);
        check_eq(uapi16_file_object_fat_serial(NULL, &small), -EINVAL);
        check_eq(uapi16_file_object_fat_serial(o, NULL), -EINVAL);
        features = WITH(features, UAPI16_FEATURE_FAT_SERIAL);
        check_stated(o, features);
        /* The serial number that the specification derives from a UUID:
         * its first four bytes, the first of them the highest. It needs a
         * UUID and a pointer to store into, and stores nothing where it
         * fails. */
        check_eq(uapi16_fat_serial_from_uuid(&read_uuid, &small), 0);
        check_eq(small, 0x01020304);
        small = 77;
        check_eq(uapi16_fat_serial_from_uuid(NULL, &small), -EINVAL);
        check_eq(uapi16_fat_serial_from_uuid(&read_uuid, NULL), -EINVAL);
        check_eq(small, 77);

        /* The object has a field of every feature of a tree now, and no
         * object has none. */
        check_same_features(features, FEATURES_OF_TREES);
        check_stated(NULL, features_none());
        check_str(label, "copied");
        check_str(name_of(o), "dir/file");

        /* A check of when it may be used needs an object. */
        check_misuse(uapi16_file_object_check_validity(NULL, 0, &e), &e, EINVAL);
        check_eq(uapi16_file_object_check_validity(NULL, 0, NULL), -EINVAL);
        check_eq(uapi16_file_object_check_validity(o, 0, &e), 0);
        check(!e);

        /* Freeing returns NULL, and takes NULL. */
        o = uapi16_file_object_free(o);
        check(!o);
        check(!uapi16_file_object_free(NULL));
}

/*
 * A list of extended attributes takes the place of what an object listed.
 * NULL takes it away, whatever the count is, and a pointer with the count 0
 * lists none, which is not read. An attribute that add_user_xattr() refuses
 * and a name that comes twice fail, and change nothing, so what was handed
 * out stays. The names and values can be those the object handed out. An
 * empty list that a reader filled in counts as stated once it is handed
 * back.
 */
static void test_user_xattr_lists(void) {
        static const char text[] = RS "{\"features\":[\"user-xattr\"],"
                                      "\"mediaType\":\"application/vnd.uapi.16.manifest\"}\n" FILE_OBJECT("a")
                                      TRAILER;
        static const uapi16_xattr_t list[] = {
                { .name = "y", .value = "1", .size = 1 },
                { .name = "x", .value = NULL, .size = 0 },
        };
        static const uapi16_xattr_t twice[] = {
                { .name = "z", .value = "1", .size = 1 },
                { .name = "z", .value = "2", .size = 1 },
        };
        static const uapi16_xattr_t wrong[] = {
                { .name = NULL, .value = "1", .size = 1 },
                { .name = "w", .value = NULL, .size = 1 },
                { .name = "\xff", .value = "1", .size = 1 },
        };
        _cleanup_(closep) int fd = manifest_file(text);
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *o = make_object("o"), *a = NULL;
        uapi16_xattr_t own[2], swapped[2];
        const char *name = NULL;
        const void *value = NULL;
        size_t count = 77, size = 77;

        /* The list, in the order of the names, in place of what was
         * listed. */
        check_eq(uapi16_file_object_add_user_xattr(o, "gone", "1", 1), 0);
        check_eq(uapi16_file_object_set_user_xattrs(o, list, ELEMENTSOF(list)), 0);
        check_eq(uapi16_file_object_user_xattrs(o, &count), 0);
        check_eq(count, 2);
        check_eq(user_xattr_of(o, 0, &name, &value, &size), 0);
        check_str(name, "x");
        check_eq(size, 0);
        check_eq(user_xattr_of(o, 1, &name, &value, &size), 0);
        check_str(name, "y");
        check_same(value, size, "1", 1);
        check_stated(o, FEATURES(UAPI16_FEATURE_USER_XATTR));

        /* What fails changes nothing. */
        check_eq(uapi16_file_object_set_user_xattrs(o, twice, ELEMENTSOF(twice)), -EINVAL);
        for (size_t i = 0; i < ELEMENTSOF(wrong); i++)
                check_eq(uapi16_file_object_set_user_xattrs(o, &wrong[i], 1), -EINVAL);
        check_eq(uapi16_file_object_set_user_xattrs(o, list, SIZE_MAX), -EINVAL);
        check_eq(uapi16_file_object_set_user_xattrs(NULL, list, ELEMENTSOF(list)), -EINVAL);
        check_eq(uapi16_file_object_user_xattrs(o, &count), 0);
        check_eq(count, 2);
        check_str(name, "y");
        check_same(value, size, "1", 1);

        /* The object's own names and values, here with the values
         * swapped. */
        check_eq(uapi16_file_object_user_xattr(o, 0, &own[0]), 0);
        check_eq(uapi16_file_object_user_xattr(o, 1, &own[1]), 0);
        swapped[0] = (uapi16_xattr_t) { .name = own[0].name, .value = own[1].value, .size = own[1].size };
        swapped[1] = (uapi16_xattr_t) { .name = own[1].name, .value = own[0].value, .size = own[0].size };
        check_eq(uapi16_file_object_set_user_xattrs(o, swapped, ELEMENTSOF(swapped)), 0);
        check_eq(user_xattr_of(o, 0, &name, &value, &size), 0);
        check_str(name, "x");
        check_same(value, size, "1", 1);
        check_eq(user_xattr_of(o, 1, &name, &value, &size), 0);
        check_str(name, "y");
        check_eq(size, 0);

        /* NULL takes the list away, whatever the count is, and a pointer
         * with the count 0 lists none. */
        check_eq(uapi16_file_object_set_user_xattrs(o, NULL, ELEMENTSOF(list)), 0);
        count = 77;
        check_eq(uapi16_file_object_user_xattrs(o, &count), -ENODATA);
        check_eq(count, 77);
        check_eq(user_xattr_of(o, 0, &name, &value, &size), -EINVAL);
        check_stated(o, features_none());
        check_eq(uapi16_file_object_set_user_xattrs(o, unreadable(), 0), 0);
        check_eq(uapi16_file_object_user_xattrs(o, &count), 0);
        check_eq(count, 0);
        check_stated(o, FEATURES(UAPI16_FEATURE_USER_XATTR));

        /* An empty list that a reader filled in is stated once it is
         * handed back. */
        reader = open_reader(fd);
        a = next_object(reader, "a");
        check_ends(reader);
        count = 77;
        check_eq(uapi16_file_object_user_xattrs(a, &count), 0);
        check_eq(count, 0);
        check_stated(a, features_none());
        check_eq(uapi16_file_object_set_user_xattrs(a, no_xattrs, 0), 0);
        check_stated(a, FEATURES(UAPI16_FEATURE_USER_XATTR));
}

/*
 * A list of header fields takes the place of those a contents object has,
 * in its order. NULL takes them all away, whatever the count is, and so
 * does a pointer with the count 0, which is not read. A field that
 * add_http_header() refuses, a name that comes twice, whatever its case,
 * and a count that nothing in memory has fail, and change nothing, so what
 * was handed out stays. The names and values can be those the object
 * handed out.
 */
static void test_http_header_lists(void) {
        static const uapi16_http_header_t list[] = {
                { .name = "X-B", .value = "2" },
                { .name = "X-A", .value = "" },
        };
        static const uapi16_http_header_t twice[] = {
                { .name = "Accept", .value = "*/*" },
                { .name = "ACCEPT", .value = "text/plain" },
        };
        /* Each is refused for its third field. */
        static const uapi16_http_header_t wrong[][4] = {
                { { "A", "1" }, { "B", "2" }, { NULL, "3" }, { "D", "4" } },
                { { "A", "1" }, { "B", "2" }, { "C", NULL }, { "D", "4" } },
                { { "A", "1" }, { "B", "2" }, { "\xff", "3" }, { "D", "4" } },
                { { "A", "1" }, { "B", "2" }, { "C", "\xff" }, { "D", "4" } },
                { { "A", "1" }, { "B", "2" }, { "b", "3" }, { "D", "4" } },
        };
        _cleanup_(uapi16_contents_object_freep) uapi16_contents_object *c = make_contents(NULL);
        uapi16_http_header_t own[2], own_twice[2], swapped[2];
        const char *name = NULL, *value = NULL;
        size_t count = 77;

        /* The list, in its order, in place of the fields the object had. */
        check_eq(uapi16_contents_object_add_http_header(c, "Gone", "1"), 0);
        check_eq(uapi16_contents_object_set_http_headers(c, list, ELEMENTSOF(list)), 0);
        check_eq(uapi16_contents_object_http_headers(c, &count), 0);
        check_eq(count, 2);
        check_eq(http_header_of(c, 0, &name, &value), 0);
        check_str(name, "X-B");
        check_str(value, "2");
        check_eq(http_header_of(c, 1, &name, &value), 0);
        check_str(name, "X-A");
        check_str(value, "");

        /* What fails changes nothing. */
        check_eq(uapi16_contents_object_set_http_headers(c, twice, ELEMENTSOF(twice)), -EINVAL);
        for (size_t i = 0; i < ELEMENTSOF(wrong); i++)
                check_eq(uapi16_contents_object_set_http_headers(c, wrong[i], ELEMENTSOF(wrong[i])), -EINVAL);
        check_eq(uapi16_contents_object_set_http_headers(c, list, SIZE_MAX), -EINVAL);
        check_eq(uapi16_contents_object_set_http_headers(NULL, list, ELEMENTSOF(list)), -EINVAL);
        check_eq(uapi16_contents_object_http_headers(c, &count), 0);
        check_eq(count, 2);
        check_str(name, "X-A");
        check_str(value, "");
        check_eq(http_header_of(c, 0, &name, &value), 0);
        check_str(name, "X-B");
        check_str(value, "2");

        /* The object's own names and values, here with the values swapped.
         * A list of them that fails changes nothing either. */
        check_eq(uapi16_contents_object_http_header(c, 0, &own[0]), 0);
        check_eq(uapi16_contents_object_http_header(c, 1, &own[1]), 0);
        own_twice[0] = own_twice[1] = own[0];
        check_eq(uapi16_contents_object_set_http_headers(c, own_twice, ELEMENTSOF(own_twice)), -EINVAL);
        swapped[0] = (uapi16_http_header_t) { .name = own[0].name, .value = own[1].value };
        swapped[1] = (uapi16_http_header_t) { .name = own[1].name, .value = own[0].value };
        check_eq(uapi16_contents_object_set_http_headers(c, swapped, ELEMENTSOF(swapped)), 0);
        check_eq(http_header_of(c, 0, &name, &value), 0);
        check_str(name, "X-B");
        check_str(value, "");
        check_eq(http_header_of(c, 1, &name, &value), 0);
        check_str(name, "X-A");
        check_str(value, "2");

        /* NULL takes the fields away, whatever the count is, and so does a
         * pointer with the count 0. */
        check_eq(uapi16_contents_object_set_http_headers(c, NULL, ELEMENTSOF(list)), 0);
        count = 77;
        check_eq(uapi16_contents_object_http_headers(c, &count), 0);
        check_eq(count, 0);
        check_eq(http_header_of(c, 0, &name, &value), -EINVAL);
        check_eq(uapi16_contents_object_set_http_headers(c, list, ELEMENTSOF(list)), 0);
        check_eq(uapi16_contents_object_set_http_headers(c, unreadable(), 0), 0);
        count = 77;
        check_eq(uapi16_contents_object_http_headers(c, &count), 0);
        check_eq(count, 0);
}

/* The extension calls of one kind of object, each with the object as a
 * pointer to void, so that one check goes through all three kinds. */
struct extension_calls {
        int (*set)(void *object, const uapi16_extension_t *extensions, size_t n_extensions,
                   uapi16_error **reterr_error);
        int (*add)(void *object, const char *name, const char *value, uapi16_error **reterr_error);
        int (*count)(const void *object, size_t *ret_count);
        int (*get)(const void *object, size_t index, uapi16_extension_t *ret_extension);
        int (*value)(const void *object, const char *name, const char **ret_value);
};

static int file_set_extensions(void *o, const uapi16_extension_t *extensions, size_t n_extensions,
                               uapi16_error **reterr_error) {
        return uapi16_file_object_set_extensions(o, extensions, n_extensions, reterr_error);
}

static int file_add_extension(void *o, const char *name, const char *value, uapi16_error **reterr_error) {
        return uapi16_file_object_add_extension(o, name, value, reterr_error);
}

static int file_extensions(const void *o, size_t *ret_count) {
        return uapi16_file_object_extensions(o, ret_count);
}

static int file_extension(const void *o, size_t index, uapi16_extension_t *ret_extension) {
        return uapi16_file_object_extension(o, index, ret_extension);
}

static int file_extension_value(const void *o, const char *name, const char **ret_value) {
        return uapi16_file_object_extension_value(o, name, ret_value);
}

static int contents_set_extensions(void *c, const uapi16_extension_t *extensions, size_t n_extensions,
                                   uapi16_error **reterr_error) {
        return uapi16_contents_object_set_extensions(c, extensions, n_extensions, reterr_error);
}

static int contents_add_extension(void *c, const char *name, const char *value, uapi16_error **reterr_error) {
        return uapi16_contents_object_add_extension(c, name, value, reterr_error);
}

static int contents_extensions(const void *c, size_t *ret_count) {
        return uapi16_contents_object_extensions(c, ret_count);
}

static int contents_extension(const void *c, size_t index, uapi16_extension_t *ret_extension) {
        return uapi16_contents_object_extension(c, index, ret_extension);
}

static int contents_extension_value(const void *c, const char *name, const char **ret_value) {
        return uapi16_contents_object_extension_value(c, name, ret_value);
}

static int signature_set_extensions(void *s, const uapi16_extension_t *extensions, size_t n_extensions,
                                    uapi16_error **reterr_error) {
        return uapi16_signature_object_set_extensions(s, extensions, n_extensions, reterr_error);
}

static int signature_add_extension(void *s, const char *name, const char *value, uapi16_error **reterr_error) {
        return uapi16_signature_object_add_extension(s, name, value, reterr_error);
}

static int signature_extensions(const void *s, size_t *ret_count) {
        return uapi16_signature_object_extensions(s, ret_count);
}

static int signature_extension(const void *s, size_t index, uapi16_extension_t *ret_extension) {
        return uapi16_signature_object_extension(s, index, ret_extension);
}

static int signature_extension_value(const void *s, const char *name, const char **ret_value) {
        return uapi16_signature_object_extension_value(s, name, ret_value);
}

static const struct extension_calls file_calls = {
        file_set_extensions, file_add_extension, file_extensions, file_extension, file_extension_value,
};
static const struct extension_calls contents_calls = {
        contents_set_extensions, contents_add_extension, contents_extensions, contents_extension,
        contents_extension_value,
};
static const struct extension_calls signature_calls = {
        signature_set_extensions, signature_add_extension, signature_extensions, signature_extension,
        signature_extension_value,
};

/* The value of the extension field `name` of `object`, NULL where it has
 * none. Any other failure fails the test. */
static const char *extension_of(const struct extension_calls *calls, const void *object, const char *name) {
        const char *value = NULL;
        int r = calls->value(object, name, &value);

        if (r == -ENODATA) {
                check(!value);
                return NULL;
        }
        check_eq(r, 0);
        check(value);
        return value;
}

/* How many extension fields `object` has. */
static size_t extension_count(const struct extension_calls *calls, const void *object) {
        size_t count = 77;

        check_eq(calls->count(object, &count), 0);
        return count;
}

/* Checks the five extension calls of a kind of object on `object`, which
 * has no extension fields, and leaves it none. They take and refuse what
 * ExtensionName::new() and ExtensionValue::parse() take and refuse. */
static void check_extension_calls(const struct extension_calls *calls, void *object) {
        /* In the order of their bytes, which is the order of the names. */
        static const char *const names[] = {
                "xA", "xA ", "xACME.Field", "xAmutableQuarry", "xA~", "xVendor-Foo", "xVendor_Foo",
        };
        static const char *const not_names[] = {
                "x", "xa", "x_A", "x1", "", "XA", "yA", "xA\xc3\xa9", "xA\xef\xbf\xbf", "xA\x01", "xA\x1f", "xA\x7f",
        };
        static const struct {
                const char *given, *kept;
        } values[] = {
                { "0", "0" },
                { " -1.5E3 ", "-1.5E3" },
                { "\"\\u00e9\\/\"", "\"\\u00e9\\/\"" },
                { "\"\xe2\x80\xa8<&>\"", "\"\xe2\x80\xa8<&>\"" },
                { "true", "true" },
                { "[ null , false ]", "[null,false]" },
                { "{ \"b\" : 1.0 , \"a\" : { \"n\" : null } }", "{\"b\":1.0,\"a\":{\"n\":null}}" },
                { "[\"\\\"\" , \"a\\\\\" ]", "[\"\\\"\",\"a\\\\\"]" },
                { "1.7976931348623158e308", "1.7976931348623158e308" },
                { "9007199254740993", "9007199254740993" },
        };
        static const char *const refused[] = {
                "",
                " ",
                "null",
                "1 2",
                "[1,]",
                "{\"a\":1,\"a\":2}",
                "\"\\u0000\"",
                "\"\\uffff\"",
                "\"\xef\xbf\xbf\"",
                "\"\\ud800\"",
                "1e400",
                "\"\xff\"",
        };
        uapi16_extension_t got = { NULL, NULL }, own[2], list[3];
        char deep[2 * 125 + 1];
        const char *value = NULL;
        size_t count = 77;

        /* None to begin with. */
        check_eq(extension_count(calls, object), 0);
        check_eq(calls->get(object, 0, &got), -EINVAL);
        check(!extension_of(calls, object, "xA"));

        /* Names of the form x<Vendor>Foobar, in the order of their names
         * whatever the order of the adds. */
        for (size_t i = ELEMENTSOF(names); i > 0; i--)
                check_eq(calls->add(object, names[i - 1], "1", NULL), 0);
        check_eq(extension_count(calls, object), ELEMENTSOF(names));
        for (size_t i = 0; i < ELEMENTSOF(names); i++) {
                check_eq(calls->get(object, i, &got), 0);
                check_str(got.name, names[i]);
                check_str(got.value, "1");
                check_str(extension_of(calls, object, names[i]), "1");
        }
        check_eq(calls->get(object, ELEMENTSOF(names), &got), -EINVAL);

        /* Other names are refused, and no object has a field of one. A name
         * that is not UTF-8 is no valid one to look for either, and neither
         * is NULL. */
        for (size_t i = 0; i < ELEMENTSOF(not_names); i++) {
                check_eq(calls->add(object, not_names[i], "1", NULL), -EINVAL);
                check(!extension_of(calls, object, not_names[i]));
        }
        check_eq(calls->add(object, "xA\xff", "1", NULL), -EINVAL);
        check_eq(calls->value(object, "xA\xff", &value), -EINVAL);
        check_eq(calls->value(object, NULL, &value), -EINVAL);
        check_eq(calls->value(object, "xA", NULL), -EINVAL);
        check_eq(calls->value(NULL, "xA", &value), -EINVAL);
        check(!value);
        check_eq(calls->add(object, NULL, "1", NULL), -EINVAL);
        check_eq(calls->add(object, "xA", NULL, NULL), -EINVAL);
        check_eq(calls->add(NULL, "xA", "1", NULL), -EINVAL);
        check_eq(calls->get(object, 0, NULL), -EINVAL);
        check_eq(calls->get(NULL, 0, &got), -EINVAL);
        check_eq(calls->count(object, NULL), -EINVAL);
        check_eq(calls->count(NULL, &count), -EINVAL);
        check_eq(count, 77);

        /* A value keeps its tokens as they were written, without the
         * whitespace between them. An add gives a name a value, and one that
         * comes again changes nothing more. */
        for (size_t i = 0; i < ELEMENTSOF(values); i++)
                for (int again = 0; again < 2; again++) {
                        check_eq(calls->add(object, "xValue", values[i].given, NULL), 0);
                        check_str(extension_of(calls, object, "xValue"), values[i].kept);
                }
        check_eq(extension_count(calls, object), ELEMENTSOF(names) + 1);

        /* What a reader refuses an add refuses, and the field stays as it
         * was. A value has at most 124 arrays and objects inside each
         * other. */
        for (size_t i = 0; i < ELEMENTSOF(refused); i++)
                check_eq(calls->add(object, "xValue", refused[i], NULL), -EINVAL);
        for (size_t depth = 124; depth <= 125; depth++) {
                memset(deep, '[', depth);
                memset(deep + depth, ']', depth);
                deep[2 * depth] = 0;
                check_eq(calls->add(object, "xDeep", deep, NULL), depth <= 124 ? 0 : -EINVAL);
        }
        check_str(extension_of(calls, object, "xValue"), values[ELEMENTSOF(values) - 1].kept);
        check_eq(extension_count(calls, object), ELEMENTSOF(names) + 2);

        /* A list takes the place of the fields the object has. A name
         * twice, a field that an add refuses and a count that nothing in
         * memory has fail, and change nothing. */
        list[0] = (uapi16_extension_t) { .name = "xB", .value = "[ 2 ]" };
        list[1] = (uapi16_extension_t) { .name = "xA", .value = "1" };
        list[2] = (uapi16_extension_t) { .name = "xB", .value = "3" };
        check_eq(calls->set(object, list, 3, NULL), -EINVAL);
        list[2] = (uapi16_extension_t) { .name = "xC", .value = "null" };
        check_eq(calls->set(object, list, 3, NULL), -EINVAL);
        list[2] = (uapi16_extension_t) { .name = NULL, .value = "1" };
        check_eq(calls->set(object, list, 3, NULL), -EINVAL);
        list[2] = (uapi16_extension_t) { .name = "xC", .value = NULL };
        check_eq(calls->set(object, list, 3, NULL), -EINVAL);
        check_eq(calls->set(object, list, SIZE_MAX, NULL), -EINVAL);
        check_eq(calls->set(NULL, list, 2, NULL), -EINVAL);
        check_eq(extension_count(calls, object), ELEMENTSOF(names) + 2);
        check_eq(calls->set(object, list, 2, NULL), 0);
        check_eq(extension_count(calls, object), 2);
        check_eq(calls->get(object, 0, &own[0]), 0);
        check_eq(calls->get(object, 1, &own[1]), 0);
        check_str(own[0].name, "xA");
        check_str(own[0].value, "1");
        check_str(own[1].name, "xB");
        check_str(own[1].value, "[2]");

        /* The object's own names and values, here with the values
         * swapped. */
        list[0] = (uapi16_extension_t) { .name = own[0].name, .value = own[1].value };
        list[1] = (uapi16_extension_t) { .name = own[1].name, .value = own[0].value };
        check_eq(calls->set(object, list, 2, NULL), 0);
        check_str(extension_of(calls, object, "xA"), "[2]");
        check_str(extension_of(calls, object, "xB"), "1");

        /* NULL takes them all away, whatever the count is, and so does a
         * count of 0, for which nothing is read. */
        check_eq(calls->set(object, NULL, 5, NULL), 0);
        check_eq(extension_count(calls, object), 0);
        check_eq(calls->add(object, "xA", "1", NULL), 0);
        check_eq(calls->set(object, unreadable(), 0, NULL), 0);
        check_eq(extension_count(calls, object), 0);
}

/* Checks the errors of the add and the set calls of a kind of object on
 * `object`, which has no extension fields and keeps none: the rule of a
 * manifest that a value breaks, at a byte the message names, the problem of
 * a name that is not UTF-8, and the field of a list, by its name, or by its
 * number where its name is refused. */
static void check_extension_errors(const struct extension_calls *calls, void *object) {
        static const struct {
                const char *name, *value, *field;
                uint64_t name_problem, problem;
                const char *message;
        } refused[] = {
                { "xa", "1", "1", 0, 0, "'xa' is not an extension name" },
                /* A key that only differs from a field by case, which a
                 * reader refuses, is no name either: a name has an x and a
                 * capital letter in front, and no field starts with an x. */
                { "Size", "1", "1", 0, 0, "'Size' is not an extension name" },
                { "xA\xff", "1", "1", UAPI16_NAME_PROBLEM_NOT_UTF8, 0, "not an extension name: name is not UTF-8" },
                /* A name is printable ASCII, as every key of an object that
                 * the specification defines keys for is. A string of the
                 * form, x, a capital letter and then ASCII, that contains a
                 * control character breaks the rule of a name that the name
                 * of a file object would break. */
                { "xA\xc3\xa9", "1", "1", 0, 0, "'xA\xc3\xa9' is not an extension name" },
                { "xA\x01", "1", "1", UAPI16_NAME_PROBLEM_CONTROL_CHARACTER, 0,
                  "'xA\\u{1}' is not an extension name: name contains a control character" },
                { "xA\x1f", "1", "1", UAPI16_NAME_PROBLEM_CONTROL_CHARACTER, 0,
                  "'xA\\u{1f}' is not an extension name: name contains a control character" },
                { "xA\x7f", "1", "1", UAPI16_NAME_PROBLEM_CONTROL_CHARACTER, 0,
                  "'xA\\u{7f}' is not an extension name: name contains a control character" },
                { "xA\xef\xbf\xbf", "1", "1", 0, 0, "'xA\\u{ffff}' is not an extension name" },
                { "xA", "null", "xA", 0, 0, "the value is null, which no extension field has" },
                { "xA", " [1,\xff]", "xA", 0, UAPI16_MANIFEST_PROBLEM_NOT_UTF8, "the value is not UTF-8 at byte 4" },
                { "xA", "[1,]", "xA", 0, UAPI16_MANIFEST_PROBLEM_NOT_JSON,
                  "the value is not valid JSON: trailing comma at byte 3" },
                { "xA", "[1e400]", "xA", 0, UAPI16_MANIFEST_PROBLEM_NOT_JSON,
                  "the value is not valid JSON: number out of range at byte 5" },
                { "xA", "{\"a\":1,\"a\":2}", "xA", 0, UAPI16_MANIFEST_PROBLEM_DUPLICATE_KEY,
                  "the value has a key twice in an object: duplicate key at byte 10" },
                { "xA", "[\"\\u0000\"]", "xA", 0, UAPI16_MANIFEST_PROBLEM_INVALID_STRING,
                  "the value has an invalid string: NUL in string at byte 9" },
        };
        _cleanup_(freep) char *large = malloc(UAPI16_RECORD_SIZE_MAX + 2);
        uapi16_extension_t list[2] = { { "xE", "1" }, { NULL, NULL } };
        uapi16_error *e = NULL, *held = NULL;
        char expected[128];
        int r;

        for (size_t i = 0; i < ELEMENTSOF(refused); i++) {
                r = calls->add(object, refused[i].name, refused[i].value, &e);
                check_error(r, e, UAPI16_ERROR_INVALID_ARGUMENT, EINVAL, NULL, CHECK_NAME | CHECK_PROBLEM);
                check_eq(uapi16_error_name_problem(e), refused[i].name_problem);
                check_eq(uapi16_error_manifest_problem(e), refused[i].problem);
                check_str(uapi16_error_message(e), refused[i].message);
                e = uapi16_error_free(e);

                /* In a list, behind a field that is taken. */
                list[1] = (uapi16_extension_t) { refused[i].name, refused[i].value };
                r = calls->set(object, list, 2, &e);
                check_error(r, e, UAPI16_ERROR_INVALID_ARGUMENT, EINVAL, NULL, CHECK_NAME | CHECK_PROBLEM);
                check_eq(uapi16_error_name_problem(e), refused[i].name_problem);
                check_eq(uapi16_error_manifest_problem(e), refused[i].problem);
                snprintf(expected, sizeof(expected), "extension field %s: %s", refused[i].field, refused[i].message);
                check_str(uapi16_error_message(e), expected);
                e = uapi16_error_free(e);
        }

        /* A string that no record holds is refused before it is read, also
         * where it is not UTF-8. One byte less is taken. */
        check(large);
        memset(large, 'a', UAPI16_RECORD_SIZE_MAX + 1);
        large[0] = large[UAPI16_RECORD_SIZE_MAX] = '"';
        large[UAPI16_RECORD_SIZE_MAX + 1] = 0;
        for (size_t i = 0; i < 2; i++) {
                large[1] = i ? '\xff' : 'a';
                r = calls->add(object, "xA", large, &e);
                check_error(r, e, UAPI16_ERROR_INVALID_ARGUMENT, EINVAL, NULL, CHECK_PROBLEM);
                check_eq(uapi16_error_manifest_problem(e), UAPI16_MANIFEST_PROBLEM_RECORD_TOO_LARGE);
                check_str(uapi16_error_message(e), "the value exceeds 4194304 bytes");
                e = uapi16_error_free(e);
                list[1] = (uapi16_extension_t) { "xA", large };
                r = calls->set(object, list, 2, &e);
                check_error(r, e, UAPI16_ERROR_INVALID_ARGUMENT, EINVAL, NULL, CHECK_PROBLEM);
                check_eq(uapi16_error_manifest_problem(e), UAPI16_MANIFEST_PROBLEM_RECORD_TOO_LARGE);
                check_str(uapi16_error_message(e), "extension field xA: the value exceeds 4194304 bytes");
                e = uapi16_error_free(e);
        }
        large[1] = 'a';
        large[UAPI16_RECORD_SIZE_MAX - 1] = '"';
        large[UAPI16_RECORD_SIZE_MAX] = 0;
        check_eq(calls->add(object, "xA", large, NULL), 0);
        check_eq(strlen(extension_of(calls, object, "xA")), UAPI16_RECORD_SIZE_MAX);
        check_eq(calls->set(object, NULL, 0, NULL), 0);

        /* A name that comes twice, and a field with a name or a value of
         * NULL, which is refused as any NULL is, behind the field. */
        list[1] = (uapi16_extension_t) { "xE", "2" };
        r = calls->set(object, list, 2, &e);
        check_error(r, e, UAPI16_ERROR_INVALID_ARGUMENT, EINVAL, NULL, 0);
        check_str(uapi16_error_message(e), "extension field xE: the name comes twice");
        e = uapi16_error_free(e);
        list[1] = (uapi16_extension_t) { NULL, "1" };
        r = calls->set(object, list, 2, &e);
        check(!strncmp(uapi16_error_message(e), "extension field 1: the call is not valid: ",
                       strlen("extension field 1: the call is not valid: ")));
        check_misuse(r, &e, EINVAL);
        list[1] = (uapi16_extension_t) { "xF", NULL };
        r = calls->set(object, list, 2, &e);
        check(!strncmp(uapi16_error_message(e), "extension field xF: the call is not valid: ",
                       strlen("extension field xF: the call is not valid: ")));
        check_misuse(r, &e, EINVAL);

        /* A `reterr` that holds an error takes no other, and the call
         * changes nothing. */
        check_eq(calls->add(object, "xa", "1", &e), -EINVAL);
        held = e;
        check_eq(calls->add(object, "xA", "1", &e), -EINVAL);
        check_eq(calls->set(object, list, 1, &e), -EINVAL);
        check(e == held);
        e = uapi16_error_free(e);
        check_eq(extension_count(calls, object), 0);
}

/*
 * The extension fields of file objects, the root among them, of contents
 * objects and of signature objects, which a vendor adds. Each kind of object
 * has the same five calls. The fields go out with their objects, through a
 * writer of records and through a manifest writer, and a reader hands them
 * out again, also on the contents objects that a file object lends.
 * quarry's values come back byte for byte. A manifest writer compares the
 * values of extension fields by the equivalence of the specification: two
 * objects of a name whose fields are equivalent are one, and the text of
 * the first one goes out, and so it is with signature objects. Two objects
 * of a directory whose fields differ are UAPI16_ERROR_DUPLICATE.
 */
static void test_extensions(void) {
        static const char quarry[] = "{\"url\":\"https://example.com/?a=1&b=<2>\",\"sep\":\"x\xe2\x80\xa8y\","
                                     "\"esc\":\"\\u003c\\/\\u00e9\",\"n\":9007199254740993,\"null\":null}";
        static const char tuf[] = "{\"custom\":{\"other\":{\"k\":\"<&>\xe2\x80\xa8\"}},\"x-foo\":\"a<b\\u2028c\"}";
        _cleanup_(closep) int records = scratch_file(), sorted = scratch_file();
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *options = make_options();
        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *w = NULL;
        _cleanup_(uapi16_writer_freep) uapi16_writer *rw = NULL;
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *root = make_object(""), *o = make_hello("a"),
                                                                *first = make_object("b"), *second = make_object("b"),
                                                                *read = NULL, *no_object = NULL;
        _cleanup_(uapi16_contents_object_freep) uapi16_contents_object *c = make_contents("blobs/1");
        _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *s = NULL, *other = NULL, *got = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        const uapi16_contents_object *lent = NULL;
        uapi16_extension_t field = { NULL, NULL };

        check_eq(uapi16_signature_object_new("pkcs7", &s), 0);
        check_eq(uapi16_signature_object_new("pkcs7", &other), 0);
        check_extension_calls(&file_calls, o);
        check_extension_calls(&file_calls, root);
        check_extension_calls(&contents_calls, c);
        check_extension_calls(&signature_calls, s);
        check_extension_errors(&file_calls, o);
        check_extension_errors(&contents_calls, c);
        check_extension_errors(&signature_calls, s);

        /* Through a writer of records and back. */
        check_eq(uapi16_file_object_add_extension(root, "xRoot", " [ 1.0 ] ", NULL), 0);
        check_eq(uapi16_file_object_add_extension(o, "xAmutableTufExt", tuf, NULL), 0);
        check_eq(uapi16_file_object_add_extension(o, "xAmutableQuarry", quarry, NULL), 0);
        check_eq(uapi16_contents_object_add_extension(c, "xContents", "{\"b\":null}", NULL), 0);
        check_eq(uapi16_file_object_add_contents_object(o, &c), 0);
        check_eq(uapi16_signature_object_add_extension(s, "xSig", "true", NULL), 0);
        rw = begin_records(root, records);
        check_eq(uapi16_writer_write_file(rw, o, NULL), 0);
        check_eq(uapi16_writer_write_signature(rw, s, NULL), 0);
        check_eq(uapi16_writer_finish(rw, NULL), 0);
        reader = open_reader(records);
        check_str(extension_of(&file_calls, root_of(reader), "xRoot"), "[1.0]");
        read = next_object(reader, "a");
        check_eq(extension_count(&file_calls, read), 2);
        check_eq(uapi16_file_object_extension(read, 0, &field), 0);
        check_str(field.name, "xAmutableQuarry");
        check_str(field.value, quarry);
        check_str(extension_of(&file_calls, read, "xAmutableTufExt"), tuf);
        check_eq(uapi16_file_object_contents_object(read, 0, &lent), 0);
        check_eq(extension_count(&contents_calls, lent), 1);
        check_eq(uapi16_contents_object_extension(lent, 0, &field), 0);
        check_str(field.name, "xContents");
        check_str(field.value, "{\"b\":null}");
        check_str(extension_of(&contents_calls, lent, "xContents"), "{\"b\":null}");
        check_eq(uapi16_reader_next(reader, &no_object, NULL), UAPI16_READ_SIGNATURES_BEGIN);
        check_eq(uapi16_reader_next_signature(reader, &got, NULL), UAPI16_READ_SIGNATURE);
        check_str(extension_of(&signature_calls, got, "xSig"), "true");
        check_eq(uapi16_reader_next_signature(reader, &got, NULL), UAPI16_READ_END);
        reader = uapi16_reader_free(reader);
        read = uapi16_file_object_free(read);
        got = uapi16_signature_object_free(got);

        /* Through a manifest writer: two objects of a name whose fields are
         * equivalent are one, with the text of the first one, and so are two
         * signature objects. */
        check_eq(uapi16_file_object_add_extension(first, "xA", "{\"a\":1,\"b\":2}", NULL), 0);
        check_eq(uapi16_file_object_add_extension(second, "xA", "{ \"b\" : 2.0, \"a\" : 1, \"c\" : null }", NULL), 0);
        check_eq(uapi16_signature_object_add_extension(s, "xTen", "10", NULL), 0);
        check_eq(uapi16_signature_object_add_extension(other, "xSig", "true", NULL), 0);
        check_eq(uapi16_signature_object_add_extension(other, "xTen", "1e1", NULL), 0);
        check_eq(uapi16_manifest_writer_open(options, sorted, &w, NULL), 0);
        check_eq(uapi16_manifest_writer_add_object(w, root, NULL), 0);
        check_eq(uapi16_manifest_writer_add_object(w, o, NULL), 0);
        check_eq(uapi16_manifest_writer_add_object(w, first, NULL), 0);
        check_eq(uapi16_manifest_writer_add_object(w, second, NULL), 0);
        check_eq(uapi16_manifest_writer_finish_signed_part(w, NULL, NULL), 0);
        check_eq(uapi16_manifest_writer_add_signature(w, s, NULL), 0);
        check_eq(uapi16_manifest_writer_add_signature(w, other, NULL), 0);
        check_eq(uapi16_manifest_writer_finish(w, NULL, NULL), 0);
        w = uapi16_manifest_writer_free(w);
        reader = open_reader(sorted);
        check_str(extension_of(&file_calls, root_of(reader), "xRoot"), "[1.0]");
        read = next_object(reader, "a");
        check_str(extension_of(&file_calls, read, "xAmutableQuarry"), quarry);
        check_str(extension_of(&file_calls, read, "xAmutableTufExt"), tuf);
        check_eq(uapi16_file_object_contents_object(read, 0, &lent), 0);
        check_str(extension_of(&contents_calls, lent, "xContents"), "{\"b\":null}");
        read = uapi16_file_object_free(read);
        read = next_object(reader, "b");
        check_eq(extension_count(&file_calls, read), 1);
        check_str(extension_of(&file_calls, read, "xA"), "{\"a\":1,\"b\":2}");
        check_eq(uapi16_reader_next(reader, &read, NULL), UAPI16_READ_SIGNATURES_BEGIN);
        check_eq(uapi16_reader_next_signature(reader, &got, NULL), UAPI16_READ_SIGNATURE);
        check_eq(extension_count(&signature_calls, got), 2);
        check_str(extension_of(&signature_calls, got, "xSig"), "true");
        check_str(extension_of(&signature_calls, got, "xTen"), "10");
        check_eq(uapi16_reader_next_signature(reader, &got, NULL), UAPI16_READ_END);

        /* Two objects of a directory whose fields differ are two different
         * directories. */
        check_eq(uapi16_file_object_set_type(first, S_IFDIR), 0);
        check_eq(uapi16_file_object_set_type(second, S_IFDIR), 0);
        check_eq(uapi16_file_object_add_extension(second, "xA", "3", NULL), 0);
        w = open_writer(options);
        check_eq(uapi16_manifest_writer_add_object(w, first, NULL), 0);
        check_eq(uapi16_manifest_writer_add_object(w, second, NULL), 0);
        check_eq(uapi16_manifest_writer_finish(w, NULL, &e), -EEXIST);
        check_eq(uapi16_error_kind(e), UAPI16_ERROR_DUPLICATE);
}

/* Checks that the contents objects of `o` name the files `files`, which
 * NULL ends, in their order, and that `o` has no others. */
static void check_contents_files(const uapi16_file_object *o, const char *const *files) {
        size_t count = 77, n;

        for (n = 0; files[n]; n++) {
                const uapi16_contents_object *c = NULL;

                check_eq(uapi16_file_object_contents_object(o, n, &c), 0);
                check_str(file_of(c), files[n]);
        }
        check_eq(uapi16_file_object_contents(o, &count), 0);
        check_eq(count, n);
}

/*
 * A list of contents objects takes the place of those a file object has,
 * in its order, and the file object takes them: every pointer of the list
 * holds NULL after the call. NULL takes them all away, whatever the count
 * is, and so does a pointer with the count 0, which is not read. A list
 * with a NULL pointer or with a contents object twice, a count that
 * nothing in memory has and no file object fail, and change nothing: the
 * caller keeps every contents object.
 */
static void test_contents_lists(void) {
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *o = make_object("o");
        uapi16_contents_object *list[] = { make_contents("blobs/1"), make_contents("blobs/2"),
                                           make_contents("blobs/3") };
        uapi16_contents_object *no_second[] = { list[0], NULL, list[2] };
        uapi16_contents_object *twice[] = { list[0], list[0], list[2] };
        const uapi16_contents_object *got = NULL;
        uint64_t offset = 77;
        size_t count = 77;

        check_eq(uapi16_contents_object_set_offset(list[1], 5), 0);
        check_eq(set_contents_file(o, "gone", NULL), 0);

        /* What fails takes nothing and changes nothing: a list with a NULL
         * pointer or with a contents object twice, here the second of
         * three. */
        check_eq(uapi16_file_object_set_contents(o, no_second, ELEMENTSOF(no_second)), -EINVAL);
        check_eq(uapi16_file_object_set_contents(o, twice, ELEMENTSOF(twice)), -EINVAL);
        check_eq(uapi16_file_object_set_contents(o, list, SIZE_MAX), -EINVAL);
        check_eq(uapi16_file_object_set_contents(NULL, list, ELEMENTSOF(list)), -EINVAL);
        check(no_second[0] == list[0] && !no_second[1] && no_second[2] == list[2]);
        check(twice[0] == list[0] && twice[1] == list[0] && twice[2] == list[2]);
        check(list[0] && list[1] && list[2]);
        check_str(file_of(list[1]), "blobs/2");
        check_contents_files(o, (const char *[]) { "gone", NULL });

        /* The list, in its order, in place of the contents objects the
         * object had. So a call that comes again with the same pointers
         * takes nothing. */
        check_eq(uapi16_file_object_set_contents(o, list, ELEMENTSOF(list)), 0);
        check(!list[0] && !list[1] && !list[2]);
        check_contents_files(o, (const char *[]) { "blobs/1", "blobs/2", "blobs/3", NULL });
        check_eq(uapi16_file_object_contents_object(o, 1, &got), 0);
        check_eq(uapi16_contents_object_offset(got, &offset), 0);
        check_eq(offset, 5);
        check_eq(uapi16_file_object_set_contents(o, list, ELEMENTSOF(list)), -EINVAL);
        check_contents_files(o, (const char *[]) { "blobs/1", "blobs/2", "blobs/3", NULL });

        /* NULL takes them all away, whatever the count is, and so does a
         * pointer with the count 0. */
        check_eq(uapi16_file_object_set_contents(o, NULL, ELEMENTSOF(list)), 0);
        check_contents_files(o, (const char *[]) { NULL });
        check_eq(set_contents_file(o, "blobs/1", NULL), 0);
        check_eq(uapi16_file_object_set_contents(o, (uapi16_contents_object **) unreadable(), 0), 0);
        check_eq(uapi16_file_object_contents(o, &count), 0);
        check_eq(count, 0);
}

/*
 * A size, a time and a device number are any 64-bit integer but the
 * largest, which their setters take for none. A reader refuses a manifest
 * that has the largest in one of these fields, with fieldRange, and C can't
 * give it to a writer. So whatever a getter stores goes back to its setter
 * as it is: a manifest with the integer below the largest in every one of
 * them goes through the getters and the setters and is written back to the
 * same bytes.
 */
static void test_largest_numbers(void) {
#define MANIFEST_OF(root_fields)                                                                    \
        RS "{\"features\":[\"device\",\"mtime\",\"size\"]," root_fields                             \
           "\"mediaType\":\"application/vnd.uapi.16.manifest\"}\n"
        static const struct {
                const char *text, *field;
        } refused[] = {
                { MANIFEST_OF("") RS "{\"name\":\"x\",\"size\":18446744073709551615}\n" TRAILER, "size" },
                { MANIFEST_OF("") RS "{\"mTimeNSec\":18446744073709551615,\"name\":\"x\"}\n" TRAILER, "mTimeNSec" },
                { MANIFEST_OF("") RS "{\"major\":18446744073709551615,\"minor\":0,\"name\":\"x\",\"type\":\"blk\"}\n"
                          TRAILER,
                  "major" },
                { MANIFEST_OF("") RS "{\"major\":0,\"minor\":18446744073709551615,\"name\":\"x\",\"type\":\"chr\"}\n"
                          TRAILER,
                  "minor" },
                { MANIFEST_OF("") RS "{\"contents\":[{\"encodedSize\":18446744073709551615,\"encoding\":\"gzip\","
                                     "\"file\":\"a\"}],\"name\":\"x\"}\n" TRAILER,
                  "encodedSize" },
                { MANIFEST_OF("") RS "{\"contents\":[{\"file\":\"a\",\"originalSize\":18446744073709551615}],"
                                     "\"name\":\"x\"}\n" TRAILER,
                  "originalSize" },
                { MANIFEST_OF("") RS "{\"name\":\"x\",\"validUntilUSec\":18446744073709551615}\n" TRAILER,
                  "validUntilUSec" },
        };
        static const struct {
                const char *text, *field;
        } refused_roots[] = {
                { MANIFEST_OF("\"mTimeNSec\":18446744073709551615,") TRAILER, "mTimeNSec" },
                { MANIFEST_OF("\"validUntilUSec\":18446744073709551615,") TRAILER, "validUntilUSec" },
        };
        static const char text[] =
                RS "{\"features\":[\"device\",\"mtime\",\"size\"],\"mTimeNSec\":18446744073709551614,"
                "\"mediaType\":\"application/vnd.uapi.16.manifest\",\"validUntilUSec\":18446744073709551614}\n"
                RS "{\"mTimeNSec\":18446744073709551614,\"name\":\"a\",\"size\":18446744073709551614,"
                "\"validUntilUSec\":18446744073709551614}\n"
                RS "{\"major\":18446744073709551614,\"minor\":18446744073709551614,\"name\":\"b\",\"type\":\"blk\"}\n"
                RS "{\"contents\":[{\"encodedSize\":18446744073709551614,\"encoding\":\"gzip\",\"file\":\"blob\","
                "\"originalSize\":18446744073709551614}],\"name\":\"c\",\"size\":18446744073709551614}\n" TRAILER;
#undef MANIFEST_OF
        _cleanup_(closep) int fd = manifest_file(text), out = scratch_file(), other = scratch_file();
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_writer_freep) uapi16_writer *w = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *root = make_object(""), *a = NULL, *b = NULL,
                                                                *c = NULL;
        _cleanup_(uapi16_contents_object_freep) uapi16_contents_object *contents = NULL;
        const uapi16_contents_object *lent = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        _cleanup_(freep) char *written = NULL;
        features_t features = { 0 };
        uint64_t number;
        size_t size;
        int r;

        /* The largest is refused in every one of the fields, also in the
         * root, which the reader reads first. */
        for (size_t i = 0; i < ELEMENTSOF(refused); i++) {
                _cleanup_(closep) int refused_fd = manifest_file(refused[i].text);
                _cleanup_(uapi16_reader_freep) uapi16_reader *refusing = open_reader(refused_fd);
                uapi16_file_object *file = NULL;

                r = uapi16_reader_next(refusing, &file, &e);
                check_refused(r, &e, "fieldRange", "x", refused[i].field);
                check(!file);
        }
        for (size_t i = 0; i < ELEMENTSOF(refused_roots); i++) {
                _cleanup_(closep) int refused_fd = manifest_file(refused_roots[i].text);
                uapi16_reader *none = NULL;

                check_eq(uapi16_reader_open(refused_fd, &none, &e), 0);
                check_eq(read_first(none, &e), -EBADMSG);
                none = uapi16_reader_free(none);
                check_str(problem_name(e), "fieldRange");
                check_str(uapi16_error_field(e), refused_roots[i].field);
                e = uapi16_error_free(e);
        }

        /* The integer below it goes from each getter to its setter, and
         * the manifest is written back as it was. */
        reader = open_reader(fd);
        features = recorded_by(root_of(reader));
        check_eq(set_root_features(root, features), 0);
        check_eq(uapi16_file_object_set_order(root, UAPI16_ORDER_NONE), 0);
        check_eq(uapi16_file_object_mtime_nsec(root_of(reader), &number), 0);
        check_eq(number, UINT64_MAX - 1);
        check_eq(uapi16_file_object_set_mtime_nsec(root, number), 0);
        check_eq(uapi16_file_object_valid_until_usec(root_of(reader), &number), 0);
        check_eq(number, UINT64_MAX - 1);
        check_eq(uapi16_file_object_set_valid_until_usec(root, number), 0);
        check_eq(new_and_begin(out, root, NULL, NULL, &w, &e), 0);
        a = next_object(reader, "a");
        check_eq(uapi16_file_object_mtime_nsec(a, &number), 0);
        check_eq(number, UINT64_MAX - 1);
        check_eq(uapi16_file_object_set_mtime_nsec(a, number), 0);
        check_eq(uapi16_file_object_size(a, &number), 0);
        check_eq(number, UINT64_MAX - 1);
        check_eq(uapi16_file_object_set_size(a, number), 0);
        check_eq(uapi16_file_object_valid_until_usec(a, &number), 0);
        check_eq(number, UINT64_MAX - 1);
        check_eq(uapi16_file_object_set_valid_until_usec(a, number), 0);
        check_eq(uapi16_writer_write_file(w, a, &e), 0);
        b = next_object(reader, "b");
        check_eq(uapi16_file_object_major(b, &number), 0);
        check_eq(number, UINT64_MAX - 1);
        check_eq(uapi16_file_object_set_major(b, number), 0);
        check_eq(uapi16_file_object_minor(b, &number), 0);
        check_eq(number, UINT64_MAX - 1);
        check_eq(uapi16_file_object_set_minor(b, number), 0);
        check_eq(uapi16_writer_write_file(w, b, &e), 0);
        c = next_object(reader, "c");
        check_eq(uapi16_file_object_contents_object(c, 0, &lent), 0);
        check_eq(uapi16_contents_object_new(&contents), 0);
        check_eq(uapi16_contents_object_set_file(contents, file_of(lent), &e), 0);
        check_eq(uapi16_contents_object_set_encoding(contents, encoding_of(lent)), 0);
        check_eq(uapi16_contents_object_encoded_size(lent, &number), 0);
        check_eq(number, UINT64_MAX - 1);
        check_eq(uapi16_contents_object_set_encoded_size(contents, number), 0);
        check_eq(uapi16_contents_object_original_size(lent, &number), 0);
        check_eq(number, UINT64_MAX - 1);
        check_eq(uapi16_contents_object_set_original_size(contents, number), 0);
        check_eq(uapi16_file_object_set_contents(c, &contents, 1), 0);
        check_eq(uapi16_file_object_size(c, &number), 0);
        check_eq(uapi16_file_object_set_size(c, number), 0);
        check_eq(uapi16_writer_write_file(w, c, &e), 0);
        check_ends(reader);
        check_eq(uapi16_writer_finish(w, &e), 0);
        w = uapi16_writer_free(w);
        written = read_all(out, &size);
        check_same(written, size, text, strlen(text));

        /* C can't give a writer the largest: it takes each field away. */
        check_eq(uapi16_file_object_set_size(a, UAPI16_SIZE_NONE), 0);
        check_eq(uapi16_file_object_set_mtime_nsec(a, UAPI16_TIME_NONE), 0);
        check_eq(uapi16_file_object_set_valid_until_usec(a, UAPI16_TIME_NONE), 0);
        check_eq(uapi16_file_object_set_major(b, UAPI16_DEVICE_NONE), 0);
        check_eq(uapi16_file_object_set_minor(b, UAPI16_DEVICE_NONE), 0);
        check_eq(uapi16_file_object_size(a, &number), -ENODATA);
        check_eq(uapi16_file_object_mtime_nsec(a, &number), -ENODATA);
        check_eq(uapi16_file_object_valid_until_usec(a, &number), -ENODATA);
        check_eq(uapi16_file_object_major(b, &number), -ENODATA);
        check_eq(uapi16_file_object_minor(b, &number), -ENODATA);
        check_eq(new_and_begin(other, root, NULL, NULL, &w, &e), 0);
        check_eq(uapi16_writer_write_file(w, a, &e), 0);
        check(!e);
}

/*
 * uapi16_file_object_retain_features() takes away the fields of every
 * feature that is not in the list it is given, so that a caller sets all it
 * knows of a file and keeps what its manifest records. The name, the type
 * and what belongs to no feature stay. A string the object handed out is
 * where it was as long as its field is there.
 */
static void test_retained_features(void) {
        static const uapi16_feature_t later_features[] = { NO_FEATURE, 64, 65, 128 };
        const features_t every = EVERY_FEATURE;
        const features_t kept = FEATURES(UAPI16_FEATURE_MODE, UAPI16_FEATURE_USER_NAME,
                                              UAPI16_FEATURE_SIZE, UAPI16_FEATURE_FLAG_NO_DUMP);
        static const uapi16_uuid_t uuid = { .bytes = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 } };
        _cleanup_(closep) int written = scratch_file();
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *recording = make_root(kept);
        _cleanup_(uapi16_writer_freep) uapi16_writer *w = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *o = make_hello("file");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *link = make_object("link");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *literal = make_object("literal");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *root = make_object("");
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        _cleanup_(freep) char *text = NULL;
        uapi16_sha256_digest_t hash = { .bytes = { 0 } };
        uapi16_uuid_t read_uuid = { .bytes = { 0 } };
        uint32_t small = 77;
        uapi16_flags_t flags = FLAGS(77, 77);
        features_t all;
        uint64_t number = 77;
        uapi16_inode_token_t token = 77;
        size_t count = 77, size = 77, text_size;
        const char *name, *user, *group, *label, *xattr = NULL, *again = NULL;
        const void *value = NULL;
        int r;

        /* A regular file with a field of many features, whose data is in
         * another file. */
        check_eq(uapi16_file_object_set_mode(o, 0644), 0);
        check_eq(uapi16_file_object_set_uid(o, 1), 0);
        check_eq(uapi16_file_object_set_gid(o, 2), 0);
        check_eq(uapi16_file_object_set_user_name(o, "user"), 0);
        check_eq(uapi16_file_object_set_group_name(o, "group"), 0);
        check_eq(uapi16_file_object_set_mtime_nsec(o, 3), 0);
        check_eq(uapi16_file_object_set_inode_token(o, 4), 0);
        check_eq(uapi16_file_object_add_user_xattr(o, "key", "value", 5), 0);
        check_eq(uapi16_file_object_set_read_only(o, UAPI16_READ_ONLY_NO), 0);
        check_eq(uapi16_file_object_set_inode_flags(o, FLAGS(NODUMP_FL | APPEND_FL, NODUMP_FL)), 0);
        check_eq(uapi16_file_object_set_dos_attributes(o, FLAGS(DOS_HIDDEN | DOS_ARCHIVE, DOS_HIDDEN)), 0);
        check_eq(set_contents_file(o, "blobs/1", &e), 0);
        all = FEATURES(UAPI16_FEATURE_MODE, UAPI16_FEATURE_UID, UAPI16_FEATURE_GID,
                       UAPI16_FEATURE_USER_NAME, UAPI16_FEATURE_GROUP_NAME, UAPI16_FEATURE_MTIME,
                       UAPI16_FEATURE_SIZE, UAPI16_FEATURE_SHA256, UAPI16_FEATURE_HARDLINK,
                       UAPI16_FEATURE_USER_XATTR, UAPI16_FEATURE_READ_ONLY,
                       UAPI16_FEATURE_FLAG_NO_DUMP, UAPI16_FEATURE_FLAG_APPEND_ONLY,
                       UAPI16_FEATURE_FLAG_HIDDEN, UAPI16_FEATURE_FLAG_ARCHIVE);
        check_stated(o, all);
        name = name_of(o);
        user = user_name_of(o);
        group = group_name_of(o);
        check_eq(user_xattr_of(o, 0, &xattr, &value, &size), 0);
        check(name && user && group && xattr && value);

        /* A manifest that records four features has no room for it as it
         * is: a writer of records refuses it for a field of another one. */
        w = begin_records(recording, written);
        r = uapi16_writer_write_file(w, o, &e);
        check_eq(r, -EBADMSG);
        check_str(problem_name(e), "unlistedFeature");
        e = uapi16_error_free(e);

        /* Every feature it has, and every feature there is: nothing
         * changes, and the strings it handed out are where they were. */
        check_eq(retain_features(o, all), 0);
        check_eq(retain_features(o, every), 0);
        check_stated(o, all);
        check(name_of(o) == name);
        check(user_name_of(o) == user);
        check(group_name_of(o) == group);
        check_eq(user_xattr_of(o, 0, &again, NULL, NULL), 0);
        check(again == xattr);
        check_str(xattr, "key");
        check_eq(uapi16_file_object_uid(o, &small), 0);
        check_eq(small, 1);

        /* A feature of a later library changes nothing, also next to those
         * the object has: the object has no fields of it. A number that is
         * no feature at all is refused, also behind one of a later library,
         * and so are a count of more features than memory holds and no
         * object. None of them changes anything. */
        for (size_t i = 0; i < ELEMENTSOF(later_features); i++) {
                uapi16_feature_t list[] = { UAPI16_FEATURE_MODE, later_features[i], UAPI16_FEATURE_NONE };
                uapi16_feature_t kept_too[FEATURES_MAX + 1];
                size_t n = list_of(all, kept_too);

                kept_too[n++] = later_features[i];
                check_eq(uapi16_file_object_retain_features(o, kept_too, n), 0);
                check_eq(uapi16_file_object_retain_features(o, list, ELEMENTSOF(list)), -EINVAL);
        }
        for (size_t i = 0; i < ELEMENTSOF(too_many_features); i++)
                check_eq(uapi16_file_object_retain_features(o, (uapi16_feature_t[]) { UAPI16_FEATURE_MODE },
                                                            too_many_features[i]),
                         -EINVAL);
        check_eq(retain_features(NULL, kept), -EINVAL);
        check_stated(o, all);
        check(group_name_of(o) == group);

        /* The four features of the manifest: the fields of these stay, and
         * those of the others are gone. The flag of the feature that stays
         * is the one the object says something about still. */
        check_eq(retain_features(o, kept), 0);
        check_stated(o, kept);
        check_eq(uapi16_file_object_mode(o, &small), 0);
        check_eq(small, 0644);
        check_eq(uapi16_file_object_size(o, &number), 0);
        check_eq(number, 5);
        check_eq(uapi16_file_object_inode_flags(o, &flags), 0);
        check_eq(flags.stated, NODUMP_FL);
        check_eq(flags.set, NODUMP_FL);
        small = 77;
        number = 77;
        check_eq(uapi16_file_object_uid(o, &small), -ENODATA);
        check_eq(uapi16_file_object_gid(o, &small), -ENODATA);
        check_eq(uapi16_file_object_mtime_nsec(o, &number), -ENODATA);
        check_eq(uapi16_file_object_sha256(o, &hash), -ENODATA);
        check_eq(uapi16_file_object_inode_token(o, &token), -ENODATA);
        check_eq(uapi16_file_object_user_xattrs(o, &count), -ENODATA);
        check_eq(user_xattr_of(o, 0, &again, NULL, NULL), -EINVAL);
        check_eq(read_only_of(o), UAPI16_READ_ONLY_UNSTATED);
        check_eq(uapi16_file_object_dos_attributes(o, &flags), 0);
        check_eq(flags.stated, 0);
        check_eq(flags.set, 0);
        check(small == 77 && number == 77 && token == 77 && count == 77 && hash.bytes[0] == 0);
        /* The string of the field that stays is where it was, and the one
         * of the field that went is none. */
        check(user_name_of(o) == user);
        check_str(user, "user");
        check(!group_name_of(o));
        /* The name, the type and where the data is belong to no feature. */
        check(name_of(o) == name);
        check_str(name, "file");
        check_eq(type_of(o), S_IFREG);
        check_eq(source_kind_of(o), UAPI16_SOURCE_KIND_FILE);

        /* The writer takes it now, with the file its data is in. */
        check_eq(uapi16_writer_write_file(w, o, &e), 0);
        check_eq(uapi16_writer_finish(w, &e), 0);
        w = uapi16_writer_free(w);
        text = read_all(written, &text_size);
        check_manifest(text, text_size);
        check(strstr(text, "\"file\":\"blobs/1\""));
        check(strstr(text, "\"userName\":\"user\""));
        check(!strstr(text, "groupName"));

        /* No feature at all, which NULL is as well, and so is a list of a
         * feature of a later library alone: the name and the type are
         * left, and where the data is. */
        check_eq(retain_features(o, FEATURES(NO_FEATURE)), 0);
        check_stated(o, features_none());
        check_eq(uapi16_file_object_set_mode(o, 0644), 0);
        check_eq(retain_features(o, features_none()), 0);
        check_stated(o, features_none());
        check_eq(uapi16_file_object_set_mode(o, 0644), 0);
        check_eq(uapi16_file_object_retain_features(o, NULL, 1), 0);
        check_stated(o, features_none());
        check(!user_name_of(o));
        check_eq(uapi16_file_object_mode(o, &small), -ENODATA);
        check_eq(uapi16_file_object_size(o, &number), -ENODATA);
        check_eq(uapi16_file_object_inode_flags(o, &flags), 0);
        check_eq(flags.stated, 0);
        check(name_of(o) == name);
        check_eq(type_of(o), S_IFREG);
        check_eq(source_kind_of(o), UAPI16_SOURCE_KIND_FILE);
        /* The file the data of a regular file is in belongs to no feature,
         * and stays. */
        check_contents_file(o, "blobs/1", 0);

        /* The target of a symbolic link is the field of a feature: it
         * stays with UAPI16_FEATURE_SYMLINK, and goes without it. The link
         * is one still. */
        check_eq(uapi16_file_object_set_type(link, S_IFLNK), 0);
        check_eq(uapi16_file_object_set_symlink_target(link, "to", 2), 0);
        check_stated(link, FEATURES(UAPI16_FEATURE_SYMLINK));
        check_eq(retain_features(link, FEATURES(UAPI16_FEATURE_SYMLINK, UAPI16_FEATURE_MODE)), 0);
        value = literal_of(link, &size);
        check_same(value, size, "to", 2);
        check_eq(source_kind_of(link), UAPI16_SOURCE_KIND_LITERAL);
        check_eq(retain_features(link, FEATURES(UAPI16_FEATURE_MODE)), 0);
        size = 77;
        check(!literal_of(link, &size));
        check_eq(size, 0);
        check_eq(source_kind_of(link), NO_SOURCE);
        check_stated(link, features_none());
        check_eq(type_of(link), S_IFLNK);
        check_str(name_of(link), "link");
        /* So does the file a symbolic link has its target in: the object
         * names it with the feature, and names none without it. */
        check_eq(set_contents_file(link, "blobs/target", &e), 0);
        check_stated(link, FEATURES(UAPI16_FEATURE_SYMLINK));
        check_eq(retain_features(link, FEATURES(UAPI16_FEATURE_SYMLINK)), 0);
        check_contents_file(link, "blobs/target", 0);
        check_eq(retain_features(link, FEATURES(UAPI16_FEATURE_MODE)), 0);
        check_contents_file(link, NULL, 0);

        /* Data that the manifest carries for a regular file belongs to no
         * feature, and stays. */
        check_eq(set_literal(literal, "data", 4), 0);
        check_eq(retain_features(literal, features_none()), 0);
        value = literal_of(literal, &size);
        check_same(value, size, "data", 4);
        check_eq(source_kind_of(literal), UAPI16_SOURCE_KIND_LITERAL);

        /* What only the root has goes and stays by its features as well:
         * the label, the UUID and the volume serial number of the file
         * system. */
        check_eq(uapi16_file_object_set_mode(root, 0755), 0);
        check_eq(uapi16_file_object_set_fs_label(root, "label"), 0);
        check_eq(uapi16_file_object_set_fs_uuid(root, &uuid), 0);
        check_eq(uapi16_file_object_set_fat_serial(root, &(uint32_t) { 7 }), 0);
        label = fs_label_of(root);
        check_str(label, "label");
        all = FEATURES(UAPI16_FEATURE_MODE, UAPI16_FEATURE_FS_LABEL, UAPI16_FEATURE_FS_UUID,
                       UAPI16_FEATURE_FAT_SERIAL);
        check_stated(root, all);
        all = FEATURES(UAPI16_FEATURE_FS_LABEL, UAPI16_FEATURE_FS_UUID);
        check_eq(retain_features(root, all), 0);
        check_stated(root, all);
        check(fs_label_of(root) == label);
        check_str(label, "label");
        check_eq(uapi16_file_object_fs_uuid(root, &read_uuid), 0);
        check_eq(memcmp(&read_uuid, &uuid, sizeof(uuid)), 0);
        small = 77;
        check_eq(uapi16_file_object_fat_serial(root, &small), -ENODATA);
        check_eq(uapi16_file_object_mode(root, &small), -ENODATA);
        check_eq(small, 77);
        check_eq(retain_features(root, FEATURES(UAPI16_FEATURE_FS_UUID)), 0);
        check(!fs_label_of(root));
        check_eq(uapi16_file_object_fs_uuid(root, &read_uuid), 0);
        check_stated(root, FEATURES(UAPI16_FEATURE_FS_UUID));
        /* It is the root still. */
        check_str(name_of(root), "");
        check_eq(type_of(root), S_IFDIR);
        for (size_t i = 0; i < ELEMENTSOF(later_features); i++) {
                uapi16_feature_t list[] = { UAPI16_FEATURE_FS_UUID, later_features[i] };

                check_eq(uapi16_file_object_retain_features(root, list, ELEMENTSOF(list)), 0);
        }
        check_stated(root, FEATURES(UAPI16_FEATURE_FS_UUID));
        /* The UUID goes like the label and the serial. */
        check_eq(retain_features(root, FEATURES(UAPI16_FEATURE_FS_LABEL)), 0);
        check_eq(uapi16_file_object_fs_uuid(root, &read_uuid), -ENODATA);
        check_stated(root, features_none());
        /* What the manifest records, its order and which files it lists
         * belong to no feature, and stay. */
        check_eq(uapi16_file_object_set_complete(recording, UAPI16_COMPLETE_NO_DIR), 0);
        check_eq(retain_features(recording, features_none()), 0);
        check_recorded(recording, kept);
        check_eq(order_of(recording), UAPI16_ORDER_CODEPOINT);
        check_eq(complete_of(recording), UAPI16_COMPLETE_NO_DIR);
        check(!e);
}

/*
 * The root is the file object with the empty name: a directory, which
 * keeps its name and its type. A new one records the default features,
 * declares the code point order and that the manifest is complete. A setter
 * stores on it whatever it is given, and a writer refuses a root with what
 * only another file object has, and any other file object with what only
 * the root has, its features, its order and its complete among them. What
 * the root has of its own, a writer of records writes and a reader hands
 * out again.
 */
static void test_roots(void) {
        static const uint32_t no_root_types[] = { S_IFREG, S_IFLNK, S_IFIFO, S_IFCHR, S_IFBLK, S_IFSOCK };
        static const char *const only_files_have[] = {
                "size", "sha256", "contents", "contents", "inodeToken", "major", "minor",
                "flagHidden", "flagSystem", "flagArchive", "gptLabel", "gptUuid", "gptTypeUuid", "gptFlags",
                "gptFlagNoAuto", "gptFlagGrowFileSystem",
        };
        static const char *const only_the_root_has[] = {
                "fsLabel", "fsUUID", "fatSerial", "gptDiskUuid", "features", "order", "complete",
        };
        static const uint64_t no_orders[] = { 2, 3, UINT64_C(1) << 63, UINT64_MAX };
        static const uint64_t no_completes[] = { 3, 4, UINT64_C(1) << 63, UINT64_MAX };
        static const uapi16_gpt_flags_t gpt_flags = 1;
        static const uapi16_flags_t grow = { .stated = UAPI16_GPT_FLAG_GROW_FILE_SYSTEM };
        static const uapi16_uuid_t uuid = { .bytes = { 16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1 } };
        _cleanup_(closep) int written = scratch_file(), refused_to = scratch_file();
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *listing = NULL;
        _cleanup_(uapi16_writer_freep) uapi16_writer *w = NULL, *none = NULL;
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *root = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *other = make_object("other");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *plain = make_object("plain");
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        uapi16_sha256_digest_t hash;
        uapi16_uuid_t read_uuid;
        features_t features;
        uint64_t number = 77;
        uapi16_inode_token_t token = 77;
        uint32_t small = 77;
        uapi16_flags_t flags = FLAGS(77, 77);
        uapi16_order_t order = 77;
        uapi16_complete_t complete = 77;
        size_t count = 77, size = 77;
        const uapi16_file_object *got;
        const char *name = NULL;
        const void *value = NULL;
        int r;

        check_eq(set_features(o, FEATURES_OF_TREES), 0);
        unhex(SHA256_OF_NOTHING, &hash);

        /* The empty name makes the root, which is a directory. */
        check_eq(uapi16_file_object_new("", &root, &e), 0);
        check(root && !e);
        check_str(name_of(root), "");
        check_eq(type_of(root), S_IFDIR);
        check_stated(root, features_none());
        check_eq(source_kind_of(root), NO_SOURCE);

        /* It records the default features, as a root that lists none does,
         * and declares the code point order, as every new root does, and
         * that the manifest is complete, as a root without the field
         * does. */
        features = FEATURES(NO_FEATURE);
        check_recorded(root, FEATURES(DEFAULT_FEATURES));
        check_eq(order_of(root), UAPI16_ORDER_CODEPOINT);
        check_eq(complete_of(root), UAPI16_COMPLETE_YES);

        /* It takes other features and gives them back, and NULL is none. A
         * feature of a later library is refused, as is a number that is no
         * feature at all and a count of more features than memory holds,
         * and changes nothing. The default features take the list away, as
         * a root that lists none records them. */
        check_eq(set_root_features(root, FEATURES(UAPI16_FEATURE_MTIME)), 0);
        check_recorded(root, FEATURES(UAPI16_FEATURE_MTIME));
        check_eq(set_root_features(root, FEATURES(NO_FEATURE)), -EOPNOTSUPP);
        check_eq(uapi16_file_object_set_features(root, (uapi16_feature_t[]) { 64 }, 1), -EOPNOTSUPP);
        check_eq(uapi16_file_object_set_features(root, (uapi16_feature_t[]) { 128 }, 1), -EOPNOTSUPP);
        check_eq(uapi16_file_object_set_features(root, (uapi16_feature_t[]) { UAPI16_FEATURE_NONE }, 1), -EINVAL);
        for (size_t i = 0; i < ELEMENTSOF(too_many_features); i++)
                check_eq(uapi16_file_object_set_features(root, (uapi16_feature_t[]) { UAPI16_FEATURE_MODE },
                                                         too_many_features[i]),
                         -EINVAL);
        check_eq(uapi16_file_object_add_feature(root, NO_FEATURE), -EOPNOTSUPP);
        check_eq(uapi16_file_object_add_feature(root, UAPI16_FEATURE_NONE), -EINVAL);
        check_eq(uapi16_file_object_remove_feature(root, UAPI16_FEATURE_NONE), -EINVAL);
        check_eq(uapi16_file_object_remove_feature(root, NO_FEATURE), 0);
        check_recorded(root, FEATURES(UAPI16_FEATURE_MTIME));
        check_eq(uapi16_file_object_set_features(root, NULL, 1), 0);
        check_eq(uapi16_file_object_set_features(root, NULL, 1), 0);
        check_recorded(root, features_none());
        check_eq(set_root_features(root, FEATURES(DEFAULT_FEATURES)), 0);
        check_recorded(root, FEATURES(DEFAULT_FEATURES));
        /* One at a time, on top of the default features of a root that
         * lists none. */
        check_eq(uapi16_file_object_add_feature(root, UAPI16_FEATURE_MTIME), 0);
        check_eq(uapi16_file_object_add_feature(root, UAPI16_FEATURE_MTIME), 0);
        check_eq(uapi16_file_object_remove_feature(root, UAPI16_FEATURE_MODE), 0);
        check_recorded(root, features_without(FEATURES(DEFAULT_FEATURES, UAPI16_FEATURE_MTIME), UAPI16_FEATURE_MODE));
        check_eq(uapi16_file_object_remove_feature(root, UAPI16_FEATURE_MTIME), 0);
        check_eq(uapi16_file_object_add_feature(root, UAPI16_FEATURE_MODE), 0);
        check_recorded(root, FEATURES(DEFAULT_FEATURES));
        check_eq(set_root_features(NULL, FEATURES(DEFAULT_FEATURES)), -EINVAL);
        check_eq(uapi16_file_object_add_feature(NULL, UAPI16_FEATURE_MODE), -EINVAL);
        check_eq(uapi16_file_object_remove_feature(NULL, UAPI16_FEATURE_MODE), -EINVAL);
        check_recorded(NULL, features_none());

        /* UAPI16_ORDER_NONE takes the order away, and the root has none
         * then. The code point order is the only one, and any other number
         * is refused as an order of a later library, and changes nothing. */
        check_eq(uapi16_file_object_set_order(root, UAPI16_ORDER_NONE), 0);
        check_eq(uapi16_file_object_set_order(root, UAPI16_ORDER_NONE), 0);
        check_eq(uapi16_file_object_order(root, &order), -ENODATA);
        check_eq(order, 77);
        for (size_t i = 0; i < ELEMENTSOF(no_orders); i++)
                check_eq(uapi16_file_object_set_order(root, no_orders[i]), -EOPNOTSUPP);
        check_eq(uapi16_file_object_order(root, &order), -ENODATA);
        check_eq(uapi16_file_object_set_order(root, UAPI16_ORDER_CODEPOINT), 0);
        check_eq(order_of(root), UAPI16_ORDER_CODEPOINT);
        for (size_t i = 0; i < ELEMENTSOF(no_orders); i++)
                check_eq(uapi16_file_object_set_order(root, no_orders[i]), -EOPNOTSUPP);
        check_eq(order_of(root), UAPI16_ORDER_CODEPOINT);
        check_eq(uapi16_file_object_set_order(NULL, UAPI16_ORDER_CODEPOINT), -EINVAL);
        check_eq(uapi16_file_object_set_order(NULL, no_orders[0]), -EINVAL);
        check_eq(uapi16_file_object_order(NULL, &order), -EINVAL);
        check_eq(uapi16_file_object_order(root, NULL), -EINVAL);

        /* The other values of complete are those of the specification, and
         * any other number is refused as one of a later library, and changes
         * nothing. UAPI16_COMPLETE_YES takes the field away. */
        check_eq(uapi16_file_object_set_complete(root, UAPI16_COMPLETE_NO_DIR), 0);
        check_eq(uapi16_file_object_set_complete(root, UAPI16_COMPLETE_NO_DIR), 0);
        check_eq(complete_of(root), UAPI16_COMPLETE_NO_DIR);
        for (size_t i = 0; i < ELEMENTSOF(no_completes); i++)
                check_eq(uapi16_file_object_set_complete(root, no_completes[i]), -EOPNOTSUPP);
        check_eq(complete_of(root), UAPI16_COMPLETE_NO_DIR);
        check_eq(uapi16_file_object_set_complete(root, UAPI16_COMPLETE_NO), 0);
        check_eq(complete_of(root), UAPI16_COMPLETE_NO);
        check_eq(uapi16_file_object_set_complete(root, UAPI16_COMPLETE_YES), 0);
        check_eq(complete_of(root), UAPI16_COMPLETE_YES);
        check_eq(uapi16_file_object_set_complete(NULL, UAPI16_COMPLETE_NO), -EINVAL);
        check_eq(uapi16_file_object_set_complete(NULL, no_completes[0]), -EINVAL);
        check_eq(uapi16_file_object_complete(NULL, &complete), -EINVAL);
        check_eq(uapi16_file_object_complete(root, NULL), -EINVAL);
        check_eq(complete, 77);

        /* Any other object has no features and no order, and says yes, as
         * an object without complete does. One that is given features has
         * those, on top of none, and no features take them away again. */
        check_recorded(other, features_none());
        check_eq(uapi16_file_object_order(other, &order), -ENODATA);
        check_eq(order, 77);
        check_eq(complete_of(other), UAPI16_COMPLETE_YES);
        check_eq(uapi16_file_object_add_feature(plain, UAPI16_FEATURE_MTIME), 0);
        check_recorded(plain, FEATURES(UAPI16_FEATURE_MTIME));
        check_eq(uapi16_file_object_remove_feature(plain, UAPI16_FEATURE_MTIME), 0);
        check_recorded(plain, features_none());
        check_eq(uapi16_file_object_set_features(plain, NULL, 0), 0);
        check_recorded(plain, features_none());

        /* It takes the type of a directory and no other. */
        check_eq(uapi16_file_object_set_type(root, S_IFDIR), 0);
        check_eq(uapi16_file_object_set_type(root, S_IFDIR | 0755), 0);
        for (size_t i = 0; i < ELEMENTSOF(no_root_types); i++)
                check_eq(uapi16_file_object_set_type(root, no_root_types[i]), -EINVAL);
        check_eq(uapi16_file_object_set_type(root, 0), -EINVAL);
        check_eq(type_of(root), S_IFDIR);
        /* So it has no target, and takes none. */
        check_eq(uapi16_file_object_set_symlink_target(root, "to", 2), -EINVAL);
        check_eq(uapi16_file_object_symlink_target(root, &value, &size), -ENODATA);
        check(!value && size == 77);

        /* It keeps its name, and no other object takes the empty one. */
        check_misuse(uapi16_file_object_set_name(root, "name", &e), &e, EINVAL);
        check_eq(uapi16_file_object_set_name(root, "name", NULL), -EINVAL);
        check_str(name_of(root), "");
        check_misuse(uapi16_file_object_set_name(other, "", &e), &e, EINVAL);
        check_eq(uapi16_file_object_set_name(other, "", NULL), -EINVAL);
        check_str(name_of(other), "other");

        /* A setter stores what only another file object has in a manifest,
         * and a writer of records refuses to begin with such a root, for
         * the field. Nothing is written. */
        for (size_t i = 0; i < ELEMENTSOF(only_files_have); i++) {
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *refused = make_object("");

                switch (i) {
                case 0:
                        check_eq(uapi16_file_object_set_size(refused, 1), 0);
                        check_eq(uapi16_file_object_size(refused, &number), 0);
                        check_eq(number, 1);
                        break;
                case 1:
                        check_eq(uapi16_file_object_set_sha256(refused, &hash), 0);
                        break;
                case 2:
                        check_eq(set_literal(refused, "target", 6), 0);
                        break;
                case 3:
                        check_eq(set_contents_file(refused, "file", NULL), 0);
                        break;
                case 4:
                        check_eq(uapi16_file_object_set_inode_token(refused, 1), 0);
                        break;
                case 5:
                        check_eq(uapi16_file_object_set_major(refused, 1), 0);
                        break;
                case 6:
                        check_eq(uapi16_file_object_set_minor(refused, 1), 0);
                        break;
                case 7:
                        check_eq(uapi16_file_object_set_dos_attributes(refused, FLAGS(DOS_HIDDEN, DOS_HIDDEN)), 0);
                        break;
                case 8:
                        check_eq(uapi16_file_object_set_dos_attributes(refused, FLAGS(DOS_SYSTEM, 0)), 0);
                        break;
                case 9:
                        check_eq(uapi16_file_object_set_dos_attributes(refused, FLAGS(DOS_ARCHIVE, 0)), 0);
                        break;
                case 10:
                        check_eq(uapi16_file_object_set_gpt_label(refused, "label"), 0);
                        break;
                case 11:
                        check_eq(uapi16_file_object_set_gpt_uuid(refused, &uuid), 0);
                        break;
                case 12:
                        check_eq(uapi16_file_object_set_gpt_type_uuid(refused, &uuid), 0);
                        break;
                case 13:
                        check_eq(uapi16_file_object_set_gpt_flags(refused, &gpt_flags), 0);
                        break;
                case 14:
                        check_eq(uapi16_file_object_set_gpt_named_flags(refused, FLAGS(UAPI16_GPT_FLAG_NO_AUTO, 0)), 0);
                        break;
                default:
                        check_eq(uapi16_file_object_set_gpt_named_flags(refused, grow), 0);
                        break;
                }
                r = new_and_begin(refused_to, refused, NULL, NULL, &none, &e);
                check_refused(r, &e, "fieldNotPermitted", "", only_files_have[i]);
                check_eq(new_and_begin(refused_to, refused, NULL, NULL, &none, NULL), -EBADMSG);
                check(!none);
        }
        check_eq(size_of(refused_to), 0);

        /* A root with several of them is refused for the one a reader
         * refuses such a record for: the field of a partition comes before
         * the DOS attribute. */
        {
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *both = make_object("");
                _cleanup_(closep) int fd = manifest_file(
                        RS "{\"features\":[\"flag-hidden\",\"gpt-label\"],\"flagHidden\":true,"
                           "\"gptLabel\":\"label\",\"mediaType\":\"" UAPI16_MANIFEST_MEDIA_TYPE "\"}\n" TRAILER);
                uapi16_reader *refusing = NULL;

                check_eq(uapi16_file_object_set_dos_attributes(both, FLAGS(DOS_HIDDEN, DOS_HIDDEN)), 0);
                check_eq(uapi16_file_object_set_gpt_label(both, "label"), 0);
                r = new_and_begin(refused_to, both, NULL, NULL, &none, &e);
                check_refused(r, &e, "fieldNotPermitted", "", "gptLabel");
                check_eq(uapi16_reader_open(fd, &refusing, &e), 0);
                r = read_first(refusing, &e);
                check_refused(r, &e, "fieldNotPermitted", "", "gptLabel");
                refusing = uapi16_reader_free(refusing);
                check_eq(size_of(refused_to), 0);
        }

        /* What is no root is none for a writer of records to begin with. */
        check_misuse(new_and_begin(refused_to, other, NULL, NULL, &none, &e), &e, EINVAL);
        check(!none);
        check_eq(size_of(refused_to), 0);

        /* The other way round: a setter stores what only the root has on
         * any other file object, and a writer of records and a writer
         * refuse such an object, with a part of the identity of a file
         * system, the UUID of a disk, features, an order or a complete
         * other than yes, for the field, and go on. */
        w = begin_records(NULL, refused_to);
        listing = open_writer(o);
        for (size_t i = 0; i < ELEMENTSOF(only_the_root_has); i++) {
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *refused = make_object("other");
                size_t before = size_of(refused_to);

                switch (i) {
                case 0:
                        check_eq(uapi16_file_object_set_fs_label(refused, "label"), 0);
                        break;
                case 1:
                        check_eq(uapi16_file_object_set_fs_uuid(refused, &uuid), 0);
                        break;
                case 2:
                        check_eq(uapi16_file_object_set_fat_serial(refused, &(uint32_t) { 1 }), 0);
                        break;
                case 3:
                        check_eq(uapi16_file_object_set_gpt_disk_uuid(refused, &uuid), 0);
                        break;
                case 4:
                        check_eq(set_root_features(refused, FEATURES(DEFAULT_FEATURES)), 0);
                        check_recorded(refused, FEATURES(DEFAULT_FEATURES));
                        break;
                case 5:
                        check_eq(uapi16_file_object_set_order(refused, UAPI16_ORDER_CODEPOINT), 0);
                        check_eq(order_of(refused), UAPI16_ORDER_CODEPOINT);
                        break;
                default:
                        check_eq(uapi16_file_object_set_complete(refused, UAPI16_COMPLETE_NO), 0);
                        check_eq(complete_of(refused), UAPI16_COMPLETE_NO);
                        break;
                }
                r = uapi16_writer_write_file(w, refused, &e);
                check_refused(r, &e, "fieldNotPermitted", "other", only_the_root_has[i]);
                r = uapi16_manifest_writer_add_object(listing, refused, &e);
                check_refused(r, &e, "fieldNotPermitted", "other", only_the_root_has[i]);
                check_eq(size_of(refused_to), before);
        }
        check_eq(uapi16_writer_write_file(w, other, &e), 0);
        check_eq(uapi16_writer_write_file(w, plain, &e), 0);
        check_eq(uapi16_writer_finish(w, &e), 0);
        w = uapi16_writer_free(w);
        check_eq(uapi16_manifest_writer_add_object(listing, other, &e), 0);
        listing = uapi16_manifest_writer_free(listing);

        /* What the root has: the attributes of its directory, and the
         * identity of its file system. */
        check_eq(uapi16_file_object_set_mode(root, 0555), 0);
        check_eq(uapi16_file_object_set_uid(root, 1), 0);
        check_eq(uapi16_file_object_set_gid(root, 2), 0);
        check_eq(uapi16_file_object_set_user_name(root, "user"), 0);
        check_eq(uapi16_file_object_set_group_name(root, "group"), 0);
        check_eq(uapi16_file_object_set_mtime_nsec(root, 3), 0);
        check_eq(uapi16_file_object_add_user_xattr(root, "k", "v", 1), 0);
        check_eq(uapi16_file_object_set_read_only(root, UAPI16_READ_ONLY_YES), 0);
        check_eq(uapi16_file_object_set_inode_flags(root, FLAGS(NODUMP_FL | IMMUTABLE_FL, NODUMP_FL)), 0);
        check_eq(uapi16_file_object_set_fs_label(root, "label"), 0);
        check_eq(uapi16_file_object_set_fs_uuid(root, &uuid), 0);
        check_eq(uapi16_file_object_set_fat_serial(root, &(uint32_t) { 0x1234abcd }), 0);
        features = FEATURES(UAPI16_FEATURE_MODE, UAPI16_FEATURE_UID, UAPI16_FEATURE_GID,
                            UAPI16_FEATURE_USER_NAME, UAPI16_FEATURE_GROUP_NAME,
                            UAPI16_FEATURE_MTIME, UAPI16_FEATURE_USER_XATTR,
                            UAPI16_FEATURE_READ_ONLY, UAPI16_FEATURE_FLAG_NO_DUMP,
                            UAPI16_FEATURE_FLAG_IMMUTABLE, UAPI16_FEATURE_FS_LABEL,
                            UAPI16_FEATURE_FS_UUID, UAPI16_FEATURE_FAT_SERIAL);
        check_stated(root, features);

        /* A writer of records begins with it, and a reader hands it out
         * with every field. The flag the root said was cleared is one the
         * manifest says by its features, as it says the other flags. */
        check_eq(set_root_features(root, FEATURES_OF_TREES), 0);
        check_eq(new_and_begin(written, root, NULL, NULL, &w, &e), 0);
        check_eq(uapi16_writer_write_file(w, plain, &e), 0);
        check_eq(uapi16_writer_finish(w, &e), 0);
        w = uapi16_writer_free(w);
        reader = open_reader(written);
        check_recorded(root_of(reader), FEATURES_OF_TREES);
        check_eq(order_of(root_of(reader)), UAPI16_ORDER_CODEPOINT);
        got = root_of(reader);
        check(got);
        check_recorded(got, FEATURES_OF_TREES);
        check_str(name_of(got), "");
        check_eq(type_of(got), S_IFDIR);
        check_eq(uapi16_file_object_mode(got, &small), 0);
        check_eq(small, 0555);
        check_eq(uapi16_file_object_uid(got, &small), 0);
        check_eq(small, 1);
        check_eq(uapi16_file_object_gid(got, &small), 0);
        check_eq(small, 2);
        check_str(user_name_of(got), "user");
        check_str(group_name_of(got), "group");
        check_eq(uapi16_file_object_mtime_nsec(got, &number), 0);
        check_eq(number, 3);
        check_eq(uapi16_file_object_user_xattrs(got, &count), 0);
        check_eq(count, 1);
        check_eq(user_xattr_of(got, 0, &name, &value, &size), 0);
        check_str(name, "k");
        check_same(value, size, "v", 1);
        check_eq(read_only_of(got), UAPI16_READ_ONLY_YES);
        check_eq(uapi16_file_object_inode_flags(got, &flags), 0);
        check_eq(flags.stated, INODE_FLAGS);
        check_eq(flags.set, NODUMP_FL);
        check_str(fs_label_of(got), "label");
        check_eq(uapi16_file_object_fs_uuid(got, &read_uuid), 0);
        check_eq(memcmp(&read_uuid, &uuid, sizeof(uuid)), 0);
        check_eq(uapi16_file_object_fat_serial(got, &small), 0);
        check_eq(small, 0x1234abcd);
        features = features_without(features, UAPI16_FEATURE_FLAG_IMMUTABLE);
        check_stated(got, features);
        /* The root has none of what only another file object has. */
        number = 77;
        check_eq(uapi16_file_object_size(got, &number), -ENODATA);
        check_eq(uapi16_file_object_sha256(got, &hash), -ENODATA);
        check_eq(uapi16_file_object_inode_token(got, &token), -ENODATA);
        check_eq(uapi16_file_object_major(got, &number), -ENODATA);
        check_eq(uapi16_file_object_minor(got, &number), -ENODATA);
        check_eq(number, 77);
        check_eq(token, 77);
        check_eq(uapi16_file_object_dos_attributes(got, &flags), 0);
        check_eq(flags.stated, 0);
        check_eq(source_kind_of(got), NO_SOURCE);
        check(!literal_of(got, NULL));
        /* It belongs to the reader, and is there while the reader reads
         * on. */
        {
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *file = next_object(reader, "plain");

                check_ends(reader);
                check_str(fs_label_of(got), "label");
                check_str(name_of(root_of(reader)), "");
        }
        got = NULL;
        check_eq(uapi16_reader_root(NULL, &got), -EINVAL);
        check_eq(uapi16_reader_root(reader, NULL), -EINVAL);
        check(!got && !e);
}

/*
 * A writer takes the root as the file object with the empty name, in any
 * order with the other file objects, and the record of the root has what
 * that object says: the attributes of the root directory, the identity of
 * its file system and when the manifest may be used. A root is checked as
 * any file object is: one with a field of a feature the manifest does not
 * record is refused, and so is one with what only another file object has.
 * The first root that is added says what the root is like. Without one,
 * the record of the root says nothing.
 */
static void test_root_adds(void) {
        static const char *const only_files_have[] = {
                "size", "sha256", "contents", "contents", "inodeToken", "major", "minor",
                "flagHidden", "flagSystem", "flagArchive",
        };
        /* Roots as only a reader hands them out: with the times the
         * manifest may be used between, revoked, and with the UUID of a
         * disk. The last one is of a manifest that records that UUID, and
         * the only one that is of no tree: a manifest writer refuses it
         * for its features, which no tree records. */
        static const struct {
                const char *manifest, *field, *written;
                bool tree_root;
                uapi16_feature_t features[FEATURES_MAX];
        } read_roots[] = {
                { RS "{\"mediaType\":\"application/vnd.uapi.16.manifest\","
                     "\"validSinceUSec\":1000}\n" TRAILER,
                  "validSinceUSec", "\"validSinceUSec\":1000", true, { DEFAULT_FEATURES } },
                { RS "{\"mediaType\":\"application/vnd.uapi.16.manifest\","
                     "\"validUntilUSec\":2000}\n" TRAILER,
                  "validUntilUSec", "\"validUntilUSec\":2000", true, { DEFAULT_FEATURES } },
                { RS "{\"mediaType\":\"application/vnd.uapi.16.manifest\","
                     "\"validity\":\"revoked\"}\n" TRAILER,
                  "validity", "\"validity\":\"revoked\"", true, { DEFAULT_FEATURES } },
                { RS "{\"features\":[\"gpt-disk-uuid\"],"
                     "\"gptDiskUuid\":\"6f1d0a42-9c1e-4b7a-8d33-520c7e11a905\","
                     "\"mediaType\":\"application/vnd.uapi.16.manifest\"}\n" TRAILER,
                  "features", "\"gptDiskUuid\":\"6f1d0a42-9c1e-4b7a-8d33-520c7e11a905\"", false,
                  { UAPI16_FEATURE_GPT_DISK_UUID } },
        };
        static const uapi16_feature_t root_features[] = { UAPI16_FEATURE_FS_UUID, UAPI16_FEATURE_FAT_SERIAL };
        static const uapi16_uuid_t uuid = { .bytes = { 16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1 } };
        _cleanup_(closep) int listed = scratch_file(), narrow_fd = scratch_file(), bare_fd = scratch_file();
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *all = make_options();
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *narrow = make_options();
        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *w = NULL;
        _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *report = NULL;
        _cleanup_(uapi16_writer_freep) uapi16_writer *none = NULL;
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *root = make_object("");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *first = make_object("");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *second = make_object("");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *unlisted = make_object("");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *nothing = make_object("");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *plain = make_object("plain");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *below = make_object("dir/below");
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        uapi16_sha256_digest_t hash;
        uapi16_uuid_t read_uuid;
        uint32_t small = 77;
        uapi16_flags_t flags = FLAGS(77, 77);
        features_t features;
        uint64_t number = 77;
        size_t count = 77, size = 77;
        const uapi16_file_object *got;
        const char *name = NULL;
        const void *value = NULL;
        int r;

        unhex(SHA256_OF_NOTHING, &hash);
        check_eq(set_features(all, FEATURES_OF_TREES), 0);
        features = FEATURES(UAPI16_FEATURE_MODE, UAPI16_FEATURE_FS_LABEL, UAPI16_FEATURE_FS_UUID);
        check_eq(set_features(narrow, features), 0);

        /* A root with all a root has: the attributes of its directory and
         * the identity of its file system. */
        check_eq(uapi16_file_object_set_mode(root, 0555), 0);
        check_eq(uapi16_file_object_set_uid(root, 1), 0);
        check_eq(uapi16_file_object_set_gid(root, 2), 0);
        check_eq(uapi16_file_object_set_user_name(root, "user"), 0);
        check_eq(uapi16_file_object_set_group_name(root, "group"), 0);
        check_eq(uapi16_file_object_set_mtime_nsec(root, 3), 0);
        check_eq(uapi16_file_object_add_user_xattr(root, "k", "v", 1), 0);
        check_eq(uapi16_file_object_set_read_only(root, UAPI16_READ_ONLY_YES), 0);
        check_eq(uapi16_file_object_set_inode_flags(root, FLAGS(NODUMP_FL | IMMUTABLE_FL, NODUMP_FL)), 0);
        check_eq(uapi16_file_object_set_fs_label(root, "label"), 0);
        check_eq(uapi16_file_object_set_fs_uuid(root, &uuid), 0);
        check_eq(uapi16_file_object_set_fat_serial(root, &(uint32_t) { 0x1234abcd }), 0);

        /* A writer whose manifest records every feature of a tree takes
         * it, after a file object here. It is no file the report counts
         * but as the directory it is. */
        check_eq(uapi16_manifest_writer_open(all, listed, &w, &e), 0);
        check_eq(uapi16_manifest_writer_add_object(w, plain, &e), 0);
        check_eq(uapi16_manifest_writer_add_object(w, root, &e), 0);

        /* A root with what only another file object has is refused for
         * the field, and the writer is as it was. */
        for (size_t i = 0; i < ELEMENTSOF(only_files_have); i++) {
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *refused = make_object("");

                switch (i) {
                case 0:
                        check_eq(uapi16_file_object_set_size(refused, 1), 0);
                        break;
                case 1:
                        check_eq(uapi16_file_object_set_sha256(refused, &hash), 0);
                        break;
                case 2:
                        check_eq(set_literal(refused, "target", 6), 0);
                        break;
                case 3:
                        check_eq(set_contents_file(refused, "file", NULL), 0);
                        break;
                case 4:
                        check_eq(uapi16_file_object_set_inode_token(refused, 1), 0);
                        break;
                case 5:
                        check_eq(uapi16_file_object_set_major(refused, 1), 0);
                        break;
                case 6:
                        check_eq(uapi16_file_object_set_minor(refused, 1), 0);
                        break;
                case 7:
                        check_eq(uapi16_file_object_set_dos_attributes(refused, FLAGS(DOS_HIDDEN, DOS_HIDDEN)), 0);
                        break;
                case 8:
                        check_eq(uapi16_file_object_set_dos_attributes(refused, FLAGS(DOS_SYSTEM, 0)), 0);
                        break;
                default:
                        check_eq(uapi16_file_object_set_dos_attributes(refused, FLAGS(DOS_ARCHIVE, 0)), 0);
                        break;
                }
                r = uapi16_manifest_writer_add_object(w, refused, &e);
                check_refused(r, &e, "fieldNotPermitted", "", only_files_have[i]);
                check_eq(uapi16_manifest_writer_add_object(w, refused, NULL), -EBADMSG);
        }
        check_eq(uapi16_manifest_writer_finish(w, &report, &e), 0);
        check_eq(files_of(report), 1);
        check_eq(directories_of(report), 1);
        check_eq(others_of(report), 0);
        report = uapi16_manifest_report_free(report);
        w = uapi16_manifest_writer_free(w);

        /* The root of the manifest has every field the object had. The
         * flag the object said was cleared is one the manifest says by its
         * features, as it says the other flags. */
        reader = open_reader(listed);
        check_recorded(root_of(reader), FEATURES_OF_TREES);
        got = root_of(reader);
        check_str(name_of(got), "");
        check_eq(type_of(got), S_IFDIR);
        check_eq(uapi16_file_object_mode(got, &small), 0);
        check_eq(small, 0555);
        check_eq(uapi16_file_object_uid(got, &small), 0);
        check_eq(small, 1);
        check_eq(uapi16_file_object_gid(got, &small), 0);
        check_eq(small, 2);
        check_str(user_name_of(got), "user");
        check_str(group_name_of(got), "group");
        check_eq(uapi16_file_object_mtime_nsec(got, &number), 0);
        check_eq(number, 3);
        check_eq(uapi16_file_object_user_xattrs(got, &count), 0);
        check_eq(count, 1);
        check_eq(user_xattr_of(got, 0, &name, &value, &size), 0);
        check_str(name, "k");
        check_same(value, size, "v", 1);
        check_eq(read_only_of(got), UAPI16_READ_ONLY_YES);
        check_eq(uapi16_file_object_inode_flags(got, &flags), 0);
        check_eq(flags.stated, INODE_FLAGS);
        check_eq(flags.set, NODUMP_FL);
        check_str(fs_label_of(got), "label");
        check_eq(uapi16_file_object_fs_uuid(got, &read_uuid), 0);
        check_eq(memcmp(&read_uuid, &uuid, sizeof(uuid)), 0);
        check_eq(uapi16_file_object_fat_serial(got, &small), 0);
        check_eq(small, 0x1234abcd);
        features = FEATURES(UAPI16_FEATURE_MODE, UAPI16_FEATURE_UID, UAPI16_FEATURE_GID,
                            UAPI16_FEATURE_USER_NAME, UAPI16_FEATURE_GROUP_NAME,
                            UAPI16_FEATURE_MTIME, UAPI16_FEATURE_USER_XATTR,
                            UAPI16_FEATURE_READ_ONLY, UAPI16_FEATURE_FLAG_NO_DUMP,
                            UAPI16_FEATURE_FS_LABEL, UAPI16_FEATURE_FS_UUID,
                            UAPI16_FEATURE_FAT_SERIAL);
        check_stated(got, features);
        {
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *file = next_object(reader, "plain");

                check_ends(reader);
        }
        reader = uapi16_reader_free(reader);

        /* A manifest that records the access mode, the label and the UUID
         * of the file system, and no volume serial number. A root with one
         * is refused for the field, and adds nothing. */
        check_eq(set_root_features(unlisted, FEATURES(UAPI16_FEATURE_MODE, UAPI16_FEATURE_FS_LABEL,
                                                      UAPI16_FEATURE_FS_UUID)),
                 0);
        check_eq(uapi16_file_object_set_mode(unlisted, 0700), 0);
        check_eq(uapi16_file_object_set_fat_serial(unlisted, &(uint32_t) { 7 }), 0);
        check_eq(uapi16_manifest_writer_open(narrow, narrow_fd, &w, &e), 0);
        r = uapi16_manifest_writer_add_object(w, unlisted, &e);
        check_refused(r, &e, "unlistedFeature", "", "fatSerial");
        check_eq(uapi16_manifest_writer_add_object(w, unlisted, NULL), -EBADMSG);

        /* A writer of records does not begin with that root either, for
         * the same field of the same file, and writes nothing. */
        r = new_and_begin(bare_fd, unlisted, NULL, NULL, &none, &e);
        check_refused(r, &e, "unlistedFeature", "", "fatSerial");
        check_eq(new_and_begin(bare_fd, unlisted, NULL, NULL, &none, NULL), -EBADMSG);
        check(!none);
        check_eq(size_of(bare_fd), 0);

        /* Added twice, the first root says what the root is like, as the
         * first object of any directory does. */
        check_eq(uapi16_file_object_set_mode(first, 0750), 0);
        check_eq(uapi16_file_object_set_fs_label(first, "first"), 0);
        check_eq(uapi16_file_object_set_fs_uuid(first, &uuid), 0);
        check_eq(uapi16_file_object_set_mode(second, 0755), 0);
        check_eq(uapi16_file_object_set_fs_label(second, "second"), 0);
        check_eq(uapi16_manifest_writer_add_object(w, first, &e), 0);
        check_eq(uapi16_manifest_writer_add_object(w, plain, &e), 0);
        check_eq(uapi16_manifest_writer_add_object(w, second, &e), 0);
        check_eq(uapi16_manifest_writer_finish(w, &report, &e), 0);
        check_eq(files_of(report), 1);
        check_eq(directories_of(report), 1);
        report = uapi16_manifest_report_free(report);
        w = uapi16_manifest_writer_free(w);
        reader = open_reader(narrow_fd);
        got = root_of(reader);
        check_eq(uapi16_file_object_mode(got, &small), 0);
        check_eq(small, 0750);
        check_str(fs_label_of(got), "first");
        check_eq(uapi16_file_object_fs_uuid(got, &read_uuid), 0);
        check_eq(memcmp(&read_uuid, &uuid, sizeof(uuid)), 0);
        small = 77;
        check_eq(uapi16_file_object_fat_serial(got, &small), -ENODATA);
        check_eq(small, 77);
        reader = uapi16_reader_free(reader);

        /* Without a root, the record of the root says nothing, and so it
         * does with a root that says nothing. */
        for (int with_root = 0; with_root < 2; with_root++) {
                empty(bare_fd);
                check_eq(uapi16_manifest_writer_open(o, bare_fd, &w, &e), 0);
                check_eq(uapi16_manifest_writer_add_object(w, below, &e), 0);
                if (with_root)
                        check_eq(uapi16_manifest_writer_add_object(w, nothing, &e), 0);
                check_eq(uapi16_manifest_writer_finish(w, &report, &e), 0);
                /* The root, and the directory of the file, which the
                 * writer made up. */
                check_eq(directories_of(report), 2);
                report = uapi16_manifest_report_free(report);
                w = uapi16_manifest_writer_free(w);
                reader = open_reader(bare_fd);
                got = root_of(reader);
                check_stated(got, features_none());
                small = 77;
                check_eq(uapi16_file_object_mode(got, &small), -ENODATA);
                check(!fs_label_of(got));
                check_eq(uapi16_file_object_fs_uuid(got, &read_uuid), -ENODATA);
                check_eq(uapi16_file_object_fat_serial(got, &small), -ENODATA);
                check_eq(small, 77);
                reader = uapi16_reader_free(reader);
        }

        /* The UUID and the volume serial number of the file system are
         * what the root has, where its file system has one. Without the
         * root, and with a root that says nothing of it, the manifest says
         * nothing of it, and with one that has it, the manifest has it. */
        for (size_t i = 0; i < ELEMENTSOF(root_features); i++) {
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *with = make_object("");

                r = set_features(o, FEATURES(DEFAULT_FEATURES, root_features[i]));
                check_eq(r, 0);
                if (root_features[i] == UAPI16_FEATURE_FS_UUID)
                        check_eq(uapi16_file_object_set_fs_uuid(with, &uuid), 0);
                else
                        check_eq(uapi16_file_object_set_fat_serial(with, &(uint32_t) { 0xfeedf00d }), 0);
                for (int has_it = -1; has_it < 2; has_it++) {
                        empty(bare_fd);
                        check_eq(uapi16_manifest_writer_open(o, bare_fd, &w, &e), 0);
                        check_eq(uapi16_manifest_writer_add_object(w, plain, &e), 0);
                        /* No root at all, one without it, and one with it.
                         * None of them counts as a field that was left out:
                         * only a walk leaves one out. */
                        if (has_it >= 0)
                                check_eq(uapi16_manifest_writer_add_object(w, has_it ? with : nothing, &e), 0);
                        check_eq(uapi16_manifest_writer_finish(w, &report, &e), 0);
                        check_eq(fields_omitted_of(report), 0);
                        report = uapi16_manifest_report_free(report);
                        w = uapi16_manifest_writer_free(w);
                        reader = open_reader(bare_fd);
                        check_recorded(root_of(reader), FEATURES(DEFAULT_FEATURES, root_features[i]));
                        got = root_of(reader);
                        small = 77;
                        if (has_it <= 0) {
                                check_stated(got, features_none());
                                check_eq(uapi16_file_object_fs_uuid(got, &read_uuid), -ENODATA);
                                check_eq(uapi16_file_object_fat_serial(got, &small), -ENODATA);
                                check_eq(small, 77);
                        } else if (root_features[i] == UAPI16_FEATURE_FS_UUID) {
                                check_stated(got, FEATURES(root_features[i]));
                                check_eq(uapi16_file_object_fs_uuid(got, &read_uuid), 0);
                                check_eq(memcmp(&read_uuid, &uuid, sizeof(uuid)), 0);
                        } else {
                                check_stated(got, FEATURES(root_features[i]));
                                check_eq(uapi16_file_object_fat_serial(got, &small), 0);
                                check_eq(small, 0xfeedf00d);
                        }
                        reader = uapi16_reader_free(reader);
                }
        }
        check_eq(set_features(o, FEATURES(DEFAULT_FEATURES)), 0);

        /* A root that a reader read says what it was read with: when its
         * manifest may be used, which a manifest writer takes as that of
         * its manifest, and the UUID of a disk, which the manifest of a
         * tree does not say, so a manifest writer refuses such a root. A
         * writer of records takes both, with the features of the root, and
         * writes the field. */
        for (size_t i = 0; i < ELEMENTSOF(read_roots); i++) {
                _cleanup_(closep) int from = manifest_file(read_roots[i].manifest), to = scratch_file(),
                                      listed_to = scratch_file();
                _cleanup_(uapi16_reader_freep) uapi16_reader *source = open_reader(from);
                _cleanup_(uapi16_writer_freep) uapi16_writer *records = NULL;
                _cleanup_(freep) char *text = NULL, *listed_text = NULL;
                size_t text_size, listed_size;

                const features_t recorded =
                        features_listed(read_roots[i].features, ELEMENTSOF(read_roots[i].features));

                got = root_of(source);
                check(got);
                check_recorded(got, recorded);
                check_eq(uapi16_manifest_writer_open(o, listed_to, &w, NULL), 0);
                r = uapi16_manifest_writer_add_object(w, got, &e);
                if (read_roots[i].tree_root)
                        check_eq(r, 0);
                else
                        check_refused(r, &e, "fieldNotPermitted", "", read_roots[i].field);
                check_listed(w, 0, 1, 0);
                w = uapi16_manifest_writer_free(w);
                listed_text = read_all(listed_to, &listed_size);
                check_manifest(listed_text, listed_size);
                check(!!strstr(listed_text, read_roots[i].written) == read_roots[i].tree_root);

                check_eq(new_and_begin(to, got, NULL, NULL, &records, &e), 0);
                check_eq(uapi16_writer_finish(records, &e), 0);
                records = uapi16_writer_free(records);
                text = read_all(to, &text_size);
                check_manifest(text, text_size);
                check(strstr(text, read_roots[i].written));
        }

        /* A root of a tree has no UUID of a disk, also where it lists no
         * features. */
        check_eq(uapi16_file_object_set_gpt_disk_uuid(nothing, &uuid), 0);
        check_eq(uapi16_manifest_writer_open(o, bare_fd, &w, &e), 0);
        r = uapi16_manifest_writer_add_object(w, nothing, &e);
        check_refused(r, &e, "fieldNotPermitted", "", "gptDiskUuid");
        w = uapi16_manifest_writer_free(w);
        check(!e);
}

/*
 * A manifest writer records the features of its options and declares the
 * code point order, whatever its root says of them. It takes a root that
 * lists the features of its options, or none, which is the default ones,
 * whatever order the root declares, and so a root that a reader read of a
 * manifest with those features. A root with other features is refused for
 * them, also one with fewer, and the writer is as it was.
 */
static void test_sorted_roots(void) {
        const features_t writer_features = FEATURES(DEFAULT_FEATURES, UAPI16_FEATURE_MTIME);
        const features_t others[] = {
                { 0 },
                FEATURES(UAPI16_FEATURE_MTIME),
                FEATURES(DEFAULT_FEATURES, UAPI16_FEATURE_MTIME, UAPI16_FEATURE_FS_LABEL),
        };
        _cleanup_(closep) int expected_fd = scratch_file();
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *w = NULL;
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *root = make_object("");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *file = make_object("file");
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        _cleanup_(freep) char *expected = NULL;
        size_t expected_size;
        int r;

        check_eq(set_features(o, writer_features), 0);
        check_eq(uapi16_file_object_set_mtime_nsec(root, 1), 0);
        check_eq(uapi16_file_object_set_mtime_nsec(file, 2), 0);
        check_eq(uapi16_manifest_writer_open(o, expected_fd, &w, &e), 0);
        check_eq(uapi16_manifest_writer_add_object(w, root, &e), 0);
        check_eq(uapi16_manifest_writer_add_object(w, file, &e), 0);
        check_eq(uapi16_manifest_writer_finish(w, NULL, &e), 0);
        w = uapi16_manifest_writer_free(w);
        expected = read_all(expected_fd, &expected_size);
        check_manifest(expected, expected_size);
        reader = open_reader(expected_fd);
        check_recorded(root_of(reader), writer_features);
        check_eq(order_of(root_of(reader)), UAPI16_ORDER_CODEPOINT);

        /* The root a reader read, and one with the features of the writer
         * or the default ones, with the code point order or without an
         * order. Each gives the same manifest. */
        for (int i = 0; i < 5; i++) {
                _cleanup_(closep) int fd = scratch_file();
                _cleanup_(freep) char *text = NULL;
                const uapi16_file_object *given = i == 4 ? root_of(reader) : root;
                size_t size;

                if (i < 4) {
                        if (i % 2)
                                check_eq(set_root_features(root, writer_features), 0);
                        else
                                check_eq(set_root_features(root, FEATURES(DEFAULT_FEATURES)), 0);
                        check_eq(uapi16_file_object_set_order(root, i < 2 ? UAPI16_ORDER_CODEPOINT : UAPI16_ORDER_NONE),
                                 0);
                }
                check_eq(uapi16_manifest_writer_open(o, fd, &w, &e), 0);
                check_eq(uapi16_manifest_writer_add_object(w, file, &e), 0);
                check_eq(uapi16_manifest_writer_add_object(w, given, &e), 0);
                check_eq(uapi16_manifest_writer_finish(w, NULL, &e), 0);
                w = uapi16_manifest_writer_free(w);
                text = read_all(fd, &size);
                check_same(text, size, expected, expected_size);
        }

        /* Other features are refused, for them, and the writer is as it
         * was, whatever order the root declares. */
        for (size_t i = 0; i < ELEMENTSOF(others); i++) {
                _cleanup_(closep) int fd = scratch_file();
                _cleanup_(freep) char *text = NULL;
                size_t size;

                check_eq(uapi16_manifest_writer_open(o, fd, &w, &e), 0);
                check_eq(set_root_features(root, others[i]), 0);
                for (int ordered = 0; ordered < 2; ordered++) {
                        check_eq(uapi16_file_object_set_order(root,
                                                              ordered ? UAPI16_ORDER_CODEPOINT : UAPI16_ORDER_NONE),
                                 0);
                        r = uapi16_manifest_writer_add_object(w, root, &e);
                        check_refused(r, &e, "fieldNotPermitted", "", "features");
                }
                check_eq(set_root_features(root, FEATURES(DEFAULT_FEATURES)), 0);
                check_eq(uapi16_manifest_writer_add_object(w, root, &e), 0);
                check_eq(uapi16_manifest_writer_add_object(w, file, &e), 0);
                check_eq(uapi16_manifest_writer_finish(w, NULL, &e), 0);
                w = uapi16_manifest_writer_free(w);
                text = read_all(fd, &size);
                check_same(text, size, expected, expected_size);
        }
        check(!e);
}

/* The `gpt` fields check_gpt() checks a file object for, and set_gpt()
 * gives it. A label, a UUID or gptFlags that is NULL is one the object does
 * not have. */
struct gpt {
        const char *label;
        const uapi16_uuid_t *uuid, *type_uuid;
        const uapi16_gpt_flags_t *flags;
        uapi16_flags_t named;
};

/* Gives `o` the `gpt` fields of `gpt`, and takes the others away. */
static void set_gpt(uapi16_file_object *o, const struct gpt *gpt) {
        check_eq(uapi16_file_object_set_gpt_label(o, gpt->label), 0);
        check_eq(uapi16_file_object_set_gpt_uuid(o, gpt->uuid), 0);
        check_eq(uapi16_file_object_set_gpt_type_uuid(o, gpt->type_uuid), 0);
        check_eq(uapi16_file_object_set_gpt_flags(o, gpt->flags), 0);
        check_eq(uapi16_file_object_set_gpt_named_flags(o, gpt->named), 0);
}

/* Checks that the `gpt` fields of `o` are those of `want`, and that a getter
 * of a field the object does not have stores nothing. A label is a copy of
 * the object. */
static void check_gpt(const uapi16_file_object *o, const struct gpt *want) {
        static const uapi16_uuid_t untouched = {
                .qwords = { UINT64_C(0x5a5a5a5a5a5a5a5a), UINT64_C(0x5a5a5a5a5a5a5a5a) },
        };
        uapi16_uuid_t uuid = untouched, type_uuid = untouched;
        uapi16_gpt_flags_t flags = 77;
        uapi16_flags_t named = FLAGS(77, 77);
        const char *label = NULL;

        check_eq(uapi16_file_object_gpt_label(o, &label), want->label ? 0 : -ENODATA);
        if (want->label) {
                check_str(label, want->label);
                check(label != want->label);
        } else
                check(!label);
        check_eq(uapi16_file_object_gpt_uuid(o, &uuid), want->uuid ? 0 : -ENODATA);
        check_eq(memcmp(&uuid, want->uuid ? want->uuid : &untouched, sizeof(uuid)), 0);
        check_eq(uapi16_file_object_gpt_type_uuid(o, &type_uuid), want->type_uuid ? 0 : -ENODATA);
        check_eq(memcmp(&type_uuid, want->type_uuid ? want->type_uuid : &untouched, sizeof(type_uuid)), 0);
        check_eq(uapi16_file_object_gpt_flags(o, &flags), want->flags ? 0 : -ENODATA);
        check(flags == (want->flags ? *want->flags : 77));
        check_eq(uapi16_file_object_gpt_named_flags(o, &named), 0);
        check(named.stated == want->named.stated && named.set == want->named.set);
}

/*
 * The `gpt` fields of a partition go in and out one by one, and NULL takes
 * each away. A getter of a field that is not there fails with -ENODATA and
 * stores nothing, but for the flags with a field of their own, which come
 * as bits. A setter changes its own fields and no others. A writer of
 * records writes the fields and the UUID of the disk of the root, and a
 * reader reads them back as the manifest has them, the empty label as
 * well. The writer leaves out flags that are cleared, which a manifest that
 * lists their features has cleared where they are not there, and refuses
 * the fields on a file that is no regular file.
 */
static void test_partitions(void) {
        static const uapi16_uuid_t uuid = { .bytes = { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 } };
        static const uapi16_uuid_t type_uuid = { .bytes = { 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2 } };
        static const uapi16_uuid_t disk_uuid = { .bytes = { 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9 } };
        static const uapi16_gpt_flags_t esp_flags = UAPI16_GPT_FLAG_NO_AUTO | UAPI16_GPT_FLAG_GROW_FILE_SYSTEM | 1;
        static const uapi16_gpt_flags_t no_flags = 0, all_flags = UINT64_MAX;
        static const char *const fields[] = {
                "gptLabel", "gptUuid", "gptTypeUuid", "gptFlags", "gptFlagNoAuto", "gptFlagGrowFileSystem",
        };
        static const char *const cleared[] = { "b", "c" };
        static const char false_flags[] =
                "\x1e{\"mediaType\":\"application/vnd.uapi.16.manifest\","
                "\"features\":[\"fs-label\",\"gpt-flag-no-auto\",\"gpt-flag-grow-file-system\"]}\n"
                "\x1e{\"name\":\"a\",\"gptFlagNoAuto\":false,\"gptFlagGrowFileSystem\":false}\n"
                "\x1e{\"mediaType\":\"application/vnd.uapi.16.trailer\"}\n";
        const uint64_t named = UAPI16_GPT_FLAG_NO_AUTO | UAPI16_GPT_FLAG_GROW_FILE_SYSTEM;
        const struct gpt esp = {
                .label = "esp",
                .uuid = &uuid,
                .type_uuid = &type_uuid,
                .flags = &esp_flags,
                .named = FLAGS(named, named),
        };
        const struct gpt none = { .named = FLAGS(0, 0) };
        const features_t partitions = FEATURES(
                UAPI16_FEATURE_GPT_LABEL, UAPI16_FEATURE_GPT_UUID, UAPI16_FEATURE_GPT_TYPE_UUID,
                UAPI16_FEATURE_GPT_DISK_UUID, UAPI16_FEATURE_GPT_FLAGS, UAPI16_FEATURE_GPT_FLAG_NO_AUTO,
                UAPI16_FEATURE_GPT_FLAG_GROW_FILE_SYSTEM, UAPI16_FEATURE_READ_ONLY);
        _cleanup_(closep) int written = scratch_file(), copy = scratch_file(), stated = manifest_file(false_flags);
        _cleanup_(freep) char *original = NULL, *copied = NULL;
        size_t original_size, copied_size;
        _cleanup_(uapi16_writer_freep) uapi16_writer *w = NULL;
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *root = make_object(""), *a = make_object("a"),
                *b = make_object("b"), *c = make_object("c"), *d = make_object("d"), *dir = make_object("e"),
                *read = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        uapi16_flags_t named_flags;
        uapi16_gpt_flags_t flags;
        uapi16_uuid_t read_uuid;
        const char *label;
        struct gpt gpt;
        int r;

        /* A new object has none of the fields, and nothing is stored, but
         * for the flags with a field of their own, of which it has none. */
        check_gpt(a, &none);
        check_stated(a, features_none());

        /* It takes every field, and hands each out as it is, with the
         * features of all of them. */
        set_gpt(a, &esp);
        check_gpt(a, &esp);
        check_stated(a, FEATURES(UAPI16_FEATURE_GPT_LABEL, UAPI16_FEATURE_GPT_UUID, UAPI16_FEATURE_GPT_TYPE_UUID,
                                 UAPI16_FEATURE_GPT_FLAGS, UAPI16_FEATURE_GPT_FLAG_NO_AUTO,
                                 UAPI16_FEATURE_GPT_FLAG_GROW_FILE_SYSTEM));
        /* The label stays where it is until it is set again, and the setter
         * takes the label of its own object. The empty string is a label. */
        label = GOT(const char *, uapi16_file_object_gpt_label, a, NULL);
        check_eq(uapi16_file_object_set_gpt_uuid(a, &uuid), 0);
        check(GOT(const char *, uapi16_file_object_gpt_label, a, NULL) == label);
        check_eq(uapi16_file_object_set_gpt_label(a, label), 0);
        check_gpt(a, &esp);
        check_eq(uapi16_file_object_set_gpt_label(a, ""), 0);
        check_str(GOT(const char *, uapi16_file_object_gpt_label, a, NULL), "");
        check(states(a, UAPI16_FEATURE_GPT_LABEL));
        check_eq(uapi16_file_object_set_gpt_label(a, "esp"), 0);

        /* A setter changes its own fields and no others: gptFlags and the
         * flags with a field of their own are fields of their own. */
        check_eq(uapi16_file_object_set_gpt_flags(a, &all_flags), 0);
        check_eq(uapi16_file_object_set_gpt_named_flags(a, FLAGS(named, 0)), 0);
        gpt = esp;
        gpt.flags = &all_flags;
        gpt.named = FLAGS(named, 0);
        check_gpt(a, &gpt);
        set_gpt(a, &esp);

        /* A flag that is not in `stated` is taken away, and the bits of `set`
         * that are not are not read, so `set` can be all of gptFlags. Any
         * other bit of `stated` fails, and changes nothing: that of readOnly
         * as no valid one, since readOnly has a setter of its own, and any
         * other as one a later library can have a field for. */
        check_eq(uapi16_file_object_set_gpt_named_flags(b, FLAGS(UAPI16_GPT_FLAG_NO_AUTO, UINT64_MAX)), 0);
        gpt = none;
        gpt.named = FLAGS(UAPI16_GPT_FLAG_NO_AUTO, UAPI16_GPT_FLAG_NO_AUTO);
        check_gpt(b, &gpt);
        check_stated(b, FEATURES(UAPI16_FEATURE_GPT_FLAG_NO_AUTO));
        check_eq(uapi16_file_object_set_gpt_named_flags(b, FLAGS(named, UAPI16_GPT_FLAG_READ_ONLY)), 0);
        gpt.named = FLAGS(named, 0);
        check_gpt(b, &gpt);
        check_stated(b, FEATURES(UAPI16_FEATURE_GPT_FLAG_NO_AUTO, UAPI16_FEATURE_GPT_FLAG_GROW_FILE_SYSTEM));
        check_eq(uapi16_file_object_set_gpt_named_flags(b, FLAGS(named | UAPI16_GPT_FLAG_READ_ONLY, named)), -EINVAL);
        check_eq(uapi16_file_object_set_gpt_named_flags(b, FLAGS(UAPI16_GPT_FLAG_READ_ONLY | 1, 0)), -EINVAL);
        check_eq(uapi16_file_object_set_gpt_named_flags(b, FLAGS(UAPI16_GPT_FLAG_NO_AUTO | 1, 0)), -EOPNOTSUPP);
        check_eq(uapi16_file_object_set_gpt_named_flags(b, FLAGS(UINT64_C(1) << 48, 0)), -EOPNOTSUPP);
        check_gpt(b, &gpt);

        /* NULL takes each field away, and so does a flag that is not in
         * `stated`. Without any field the object has no partition. */
        set_gpt(c, &esp);
        set_gpt(c, &none);
        check_gpt(c, &none);
        check_stated(c, features_none());

        /* What a call can't take fails, and changes nothing. */
        set_gpt(c, &esp);
        check_eq(uapi16_file_object_set_gpt_label(c, "\xff"), -EINVAL);
        check_eq(uapi16_file_object_set_gpt_label(NULL, "esp"), -EINVAL);
        check_eq(uapi16_file_object_set_gpt_uuid(NULL, &uuid), -EINVAL);
        check_eq(uapi16_file_object_set_gpt_type_uuid(NULL, &type_uuid), -EINVAL);
        check_eq(uapi16_file_object_set_gpt_flags(NULL, &esp_flags), -EINVAL);
        check_eq(uapi16_file_object_set_gpt_named_flags(NULL, FLAGS(0, 0)), -EINVAL);
        check_eq(uapi16_file_object_gpt_label(NULL, &label), -EINVAL);
        check_eq(uapi16_file_object_gpt_label(c, NULL), -EINVAL);
        check_eq(uapi16_file_object_gpt_uuid(NULL, &read_uuid), -EINVAL);
        check_eq(uapi16_file_object_gpt_uuid(c, NULL), -EINVAL);
        check_eq(uapi16_file_object_gpt_type_uuid(NULL, &read_uuid), -EINVAL);
        check_eq(uapi16_file_object_gpt_type_uuid(c, NULL), -EINVAL);
        check_eq(uapi16_file_object_gpt_flags(NULL, &flags), -EINVAL);
        check_eq(uapi16_file_object_gpt_flags(c, NULL), -EINVAL);
        check_eq(uapi16_file_object_gpt_named_flags(NULL, &named_flags), -EINVAL);
        check_eq(uapi16_file_object_gpt_named_flags(c, NULL), -EINVAL);
        check_gpt(c, &esp);
        set_gpt(c, &none);

        /* The fields go with their features, and with none of them the
         * partition goes. */
        check_eq(retain_features(a, FEATURES(UAPI16_FEATURE_GPT_UUID, UAPI16_FEATURE_GPT_TYPE_UUID,
                                             UAPI16_FEATURE_GPT_FLAGS, UAPI16_FEATURE_GPT_FLAG_NO_AUTO,
                                             UAPI16_FEATURE_GPT_FLAG_GROW_FILE_SYSTEM)),
                 0);
        gpt = esp;
        gpt.label = NULL;
        check_gpt(a, &gpt);
        check_eq(retain_features(a, features_none()), 0);
        check_gpt(a, &none);
        set_gpt(a, &esp);

        /* The UUID of the disk, which the root has. */
        check_eq(uapi16_file_object_gpt_disk_uuid(root, &read_uuid), -ENODATA);
        check_eq(uapi16_file_object_set_gpt_disk_uuid(root, &disk_uuid), 0);
        check_eq(uapi16_file_object_gpt_disk_uuid(root, &read_uuid), 0);
        check_eq(memcmp(&read_uuid, &disk_uuid, sizeof(read_uuid)), 0);
        check_stated(root, FEATURES(UAPI16_FEATURE_GPT_DISK_UUID));
        check_eq(uapi16_file_object_set_gpt_disk_uuid(NULL, &disk_uuid), -EINVAL);
        check_eq(uapi16_file_object_gpt_disk_uuid(NULL, &read_uuid), -EINVAL);
        check_eq(uapi16_file_object_gpt_disk_uuid(root, NULL), -EINVAL);
        check_eq(uapi16_file_object_set_gpt_disk_uuid(root, NULL), 0);
        check_eq(uapi16_file_object_gpt_disk_uuid(root, &read_uuid), -ENODATA);
        check_eq(uapi16_file_object_set_gpt_disk_uuid(root, &disk_uuid), 0);

        /* What a writer of records writes, a reader reads back. The flags of
         * "b" are cleared, which the writer leaves out, and which the
         * features of the manifest say: the reader fills them in, for "c",
         * which has no field of a partition, and "d", which has the empty
         * label, as well. A copy of the manifest is the same bytes. */
        check_eq(uapi16_file_object_set_gpt_label(d, ""), 0);
        check_eq(set_root_features(root, partitions), 0);
        check_eq(new_and_begin(written, root, NULL, NULL, &w, &e), 0);
        check_eq(uapi16_writer_write_file(w, a, &e), 0);
        check_eq(uapi16_writer_write_file(w, b, &e), 0);
        check_eq(uapi16_writer_write_file(w, c, &e), 0);
        /* gptFlags and readOnly that contradict each other are refused, and
         * the writer goes on. */
        set_gpt(c, &esp);
        check_eq(uapi16_file_object_set_read_only(c, UAPI16_READ_ONLY_YES), 0);
        r = uapi16_writer_write_file(w, c, &e);
        check_refused(r, &e, "contradiction", "c", "gptFlags");
        check_eq(uapi16_file_object_set_read_only(c, UAPI16_READ_ONLY_UNSTATED), 0);
        set_gpt(c, &none);
        check_eq(uapi16_writer_write_file(w, d, &e), 0);
        /* A setter stores each field on a file that is no regular file, and
         * a writer refuses it, and goes on. */
        check_eq(uapi16_file_object_set_type(dir, S_IFDIR), 0);
        for (size_t i = 0; i < ELEMENTSOF(fields); i++) {
                switch (i) {
                case 0:
                        check_eq(uapi16_file_object_set_gpt_label(dir, "esp"), 0);
                        break;
                case 1:
                        check_eq(uapi16_file_object_set_gpt_uuid(dir, &uuid), 0);
                        break;
                case 2:
                        check_eq(uapi16_file_object_set_gpt_type_uuid(dir, &type_uuid), 0);
                        break;
                case 3:
                        check_eq(uapi16_file_object_set_gpt_flags(dir, &esp_flags), 0);
                        break;
                case 4:
                        check_eq(uapi16_file_object_set_gpt_named_flags(dir, FLAGS(UAPI16_GPT_FLAG_NO_AUTO, 0)), 0);
                        break;
                default:
                        r = uapi16_file_object_set_gpt_named_flags(dir, FLAGS(UAPI16_GPT_FLAG_GROW_FILE_SYSTEM, 0));
                        check_eq(r, 0);
                        break;
                }
                r = uapi16_writer_write_file(w, dir, &e);
                check_refused(r, &e, "fieldNotPermitted", "e", fields[i]);
                set_gpt(dir, &none);
        }
        check_eq(uapi16_writer_finish(w, &e), 0);
        w = uapi16_writer_free(w);
        reader = open_reader(written);
        check_eq(uapi16_file_object_gpt_disk_uuid(root_of(reader), &read_uuid), 0);
        check_eq(memcmp(&read_uuid, &disk_uuid, sizeof(read_uuid)), 0);
        check_eq(new_and_begin(copy, root_of(reader), NULL, NULL, &w, &e), 0);
        read = next_object(reader, "a");
        check_gpt(read, &esp);
        check_eq(uapi16_writer_write_file(w, read, &e), 0);
        read = uapi16_file_object_free(read);
        gpt = none;
        gpt.flags = &no_flags;
        gpt.named = FLAGS(named, 0);
        for (size_t i = 0; i < ELEMENTSOF(cleared); i++) {
                read = next_object(reader, cleared[i]);
                check_gpt(read, &gpt);
                check_stated(read, features_none());
                check_eq(uapi16_writer_write_file(w, read, &e), 0);
                read = uapi16_file_object_free(read);
        }
        read = next_object(reader, "d");
        gpt.label = "";
        check_gpt(read, &gpt);
        check_stated(read, FEATURES(UAPI16_FEATURE_GPT_LABEL));
        check_eq(uapi16_writer_write_file(w, read, &e), 0);
        read = uapi16_file_object_free(read);
        check_ends(reader);
        reader = uapi16_reader_free(reader);
        check_eq(uapi16_writer_finish(w, &e), 0);
        w = uapi16_writer_free(w);
        original = read_all(written, &original_size);
        copied = read_all(copy, &copied_size);
        check_same(copied, copied_size, original, original_size);

        /* A manifest that has the flags as false has them, and the empty
         * label of a file system that has none is filled in. */
        reader = open_reader(stated);
        check_str(GOT(const char *, uapi16_file_object_fs_label, root_of(reader), NULL), "");
        check_stated(root_of(reader), features_none());
        read = next_object(reader, "a");
        gpt = none;
        gpt.named = FLAGS(named, 0);
        check_gpt(read, &gpt);
        check_ends(reader);
        check(!e);
}

/*
 * What systemd-repart gives a writer of records for a partition: gptFlags,
 * and the two flags with a field of their own as the bits of all of them.
 * A manifest that lists the features of the three has a flag cleared where
 * its field is not there, and gptFlags with only those flags set whose
 * fields are true. So the writer leaves out a flag that is cleared, and
 * gptFlags that have no other flags set.
 */
static void test_repart_partitions(void) {
        static const uapi16_uuid_t type_uuid = { .bytes = { 0x4f, 0x68, 0xbc, 0xe3, 0xe8, 0xcd, 0x4d, 0xb1,
                                                            0x96, 0xe7, 0xfb, 0xca, 0xf9, 0x84, 0xb7, 0x09 } };
        static const uapi16_uuid_t uuid = { .bytes = { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 } };
        static const struct {
                const char *name, *label;
                uapi16_gpt_flags_t flags;
        } partitions[] = {
                { "esp", "esp", 0 },
                { "root", "root-x86-64", UAPI16_GPT_FLAG_NO_AUTO | UAPI16_GPT_FLAG_GROW_FILE_SYSTEM | 1 },
                { "usr", "usr-x86-64", UAPI16_GPT_FLAG_GROW_FILE_SYSTEM | UAPI16_GPT_FLAG_READ_ONLY },
                { "var", "var-x86-64", UAPI16_GPT_FLAG_NO_AUTO | UAPI16_GPT_FLAG_GROW_FILE_SYSTEM },
        };
        static const char text[] =
                "\x1e{\"features\":[\"gpt-flag-grow-file-system\",\"gpt-flag-no-auto\",\"gpt-flags\","
                "\"gpt-label\",\"gpt-type-uuid\",\"gpt-uuid\"],\"mediaType\":\"application/vnd.uapi.16.manifest\"}\n"
                "\x1e{\"gptLabel\":\"esp\",\"gptTypeUuid\":\"4f68bce3-e8cd-4db1-96e7-fbcaf984b709\","
                "\"gptUuid\":\"01010101-0101-0101-0101-010101010101\",\"name\":\"esp\"}\n"
                "\x1e{\"gptFlagGrowFileSystem\":true,\"gptFlagNoAuto\":true,\"gptFlags\":9799832789158199297,"
                "\"gptLabel\":\"root-x86-64\",\"gptTypeUuid\":\"4f68bce3-e8cd-4db1-96e7-fbcaf984b709\","
                "\"gptUuid\":\"01010101-0101-0101-0101-010101010101\",\"name\":\"root\"}\n"
                "\x1e{\"gptFlagGrowFileSystem\":true,\"gptFlags\":1729382256910270464,"
                "\"gptLabel\":\"usr-x86-64\",\"gptTypeUuid\":\"4f68bce3-e8cd-4db1-96e7-fbcaf984b709\","
                "\"gptUuid\":\"01010101-0101-0101-0101-010101010101\",\"name\":\"usr\"}\n"
                "\x1e{\"gptFlagGrowFileSystem\":true,\"gptFlagNoAuto\":true,"
                "\"gptLabel\":\"var-x86-64\",\"gptTypeUuid\":\"4f68bce3-e8cd-4db1-96e7-fbcaf984b709\","
                "\"gptUuid\":\"01010101-0101-0101-0101-010101010101\",\"name\":\"var\"}\n"
                "\x1e{\"mediaType\":\"application/vnd.uapi.16.trailer\"}\n";
        _cleanup_(closep) int written = scratch_file();
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *root = make_object("");
        _cleanup_(uapi16_writer_freep) uapi16_writer *w = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        _cleanup_(freep) char *got = NULL;
        size_t size;

        check_eq(set_root_features(root, FEATURES(UAPI16_FEATURE_GPT_LABEL, UAPI16_FEATURE_GPT_UUID,
                                                  UAPI16_FEATURE_GPT_TYPE_UUID, UAPI16_FEATURE_GPT_FLAGS,
                                                  UAPI16_FEATURE_GPT_FLAG_NO_AUTO,
                                                  UAPI16_FEATURE_GPT_FLAG_GROW_FILE_SYSTEM)),
                 0);
        check_eq(uapi16_file_object_set_order(root, UAPI16_ORDER_NONE), 0);
        check_eq(new_and_begin(written, root, NULL, NULL, &w, &e), 0);
        for (size_t i = 0; i < ELEMENTSOF(partitions); i++) {
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *p = make_object(partitions[i].name);

                check_eq(uapi16_file_object_set_gpt_type_uuid(p, &type_uuid), 0);
                check_eq(uapi16_file_object_set_gpt_uuid(p, &uuid), 0);
                check_eq(uapi16_file_object_set_gpt_label(p, partitions[i].label), 0);
                check_eq(uapi16_file_object_set_gpt_flags(p, &partitions[i].flags), 0);
                check_eq(uapi16_file_object_set_gpt_named_flags(
                                 p, FLAGS(UAPI16_GPT_FLAG_NO_AUTO | UAPI16_GPT_FLAG_GROW_FILE_SYSTEM,
                                          partitions[i].flags)),
                         0);
                check_eq(uapi16_writer_write_file(w, p, &e), 0);
        }
        check_eq(uapi16_writer_finish(w, &e), 0);
        got = read_all(written, &size);
        check_same(got, size, text, strlen(text));
        check(!e);
}

/*
 * What a reader filled in is not in the record of an object, and reads
 * like any other value. A writer leaves it out, and holds it neither
 * against the type of the object nor against the features of the manifest
 * it writes: a regular file that is made a directory, and a read-only file
 * in a manifest that records no flags of partitions and in one that does.
 * A value a caller sets is its own, also where a reader filled in the
 * same, and is written, and so is a label of the file system it sets. A
 * manifest is written back to the same bytes, the empty label of the file
 * system of its root among them.
 */
static void test_filled_in_partitions(void) {
        static const char text[] =
                "\x1e{\"features\":[\"fs-label\",\"gpt-flag-no-auto\",\"gpt-flags\",\"read-only\"],"
                "\"mediaType\":\"application/vnd.uapi.16.manifest\"}\n"
                "\x1e{\"name\":\"a\"}\n"
                "\x1e{\"mediaType\":\"application/vnd.uapi.16.trailer\"}\n";
        static const char read_only_text[] =
                "\x1e{\"features\":[\"fs-label\",\"gpt-flag-no-auto\",\"gpt-flags\",\"read-only\"],"
                "\"mediaType\":\"application/vnd.uapi.16.manifest\"}\n"
                "\x1e{\"name\":\"a\",\"readOnly\":true}\n"
                "\x1e{\"mediaType\":\"application/vnd.uapi.16.trailer\"}\n";
        static const char set_text[] =
                "\x1e{\"features\":[\"fs-label\",\"gpt-flag-no-auto\",\"gpt-flags\",\"read-only\"],"
                "\"fsLabel\":\"\",\"mediaType\":\"application/vnd.uapi.16.manifest\"}\n"
                "\x1e{\"gptFlagNoAuto\":true,\"gptFlags\":9223372036854775809,\"name\":\"a\"}\n"
                "\x1e{\"mediaType\":\"application/vnd.uapi.16.trailer\"}\n";
        _cleanup_(closep) int fd = manifest_file(text), copy = scratch_file(), other = scratch_file(),
                              read_only_copy = scratch_file(), set = scratch_file();
        _cleanup_(uapi16_writer_freep) uapi16_writer *w = NULL;
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *a = NULL, *root = make_object("");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *read_only = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        _cleanup_(freep) char *copied = NULL, *read_only_copied = NULL, *written = NULL;
        features_t features = { 0 };
        uapi16_gpt_flags_t flags = 77;
        uapi16_flags_t named = FLAGS(77, 77);
        size_t size;

        reader = open_reader(fd);
        features = recorded_by(root_of(reader));
        check_eq(order_of(root_of(reader)), UAPI16_ORDER_NONE);
        read_only = make_root(FEATURES(UAPI16_FEATURE_READ_ONLY));
        check_eq(uapi16_file_object_set_order(read_only, UAPI16_ORDER_NONE), 0);
        a = next_object(reader, "a");
        check_ends(reader);
        check_stated(root_of(reader), features_none());
        check_stated(a, features_none());

        /* Written back as it was read, to the same bytes. */
        check_eq(new_and_begin(copy, root_of(reader), NULL, NULL, &w, &e), 0);
        check_eq(uapi16_writer_write_file(w, a, &e), 0);
        check_eq(uapi16_writer_finish(w, &e), 0);
        w = uapi16_writer_free(w);
        copied = read_all(copy, &size);
        check_same(copied, size, text, strlen(text));

        /* gptFlags of 0 and a gptFlagNoAuto that is cleared, which the
         * reader filled in, read like any other value. */
        check_eq(uapi16_file_object_gpt_flags(a, &flags), 0);
        check_eq(flags, 0);
        check_eq(uapi16_file_object_gpt_named_flags(a, &named), 0);
        check(named.stated == UAPI16_GPT_FLAG_NO_AUTO && named.set == 0);

        /* A regular file made a directory has no flags of a partition to
         * refuse. */
        check_eq(uapi16_file_object_set_type(a, S_IFDIR), 0);
        check_eq(new_and_begin(other, root_of(reader), NULL, NULL, &w, &e), 0);
        check_eq(uapi16_writer_write_file(w, a, &e), 0);
        w = uapi16_writer_free(w);
        check_eq(uapi16_file_object_set_type(a, S_IFREG), 0);

        /* A read-only file has no gptFlags to contradict where the manifest
         * records none. Where it does, gptFlags that are not there have the
         * read-only flag set, which agrees with it. The gptFlags of 0 that
         * the reader filled in stay, and the writer leaves them out. */
        check_eq(uapi16_file_object_set_read_only(a, UAPI16_READ_ONLY_YES), 0);
        check_eq(new_and_begin(other, read_only, NULL, NULL, &w, &e), 0);
        check_eq(uapi16_writer_write_file(w, a, &e), 0);
        w = uapi16_writer_free(w);
        check_eq(uapi16_file_object_gpt_flags(a, &flags), 0);
        check_eq(flags, 0);
        check_eq(new_and_begin(read_only_copy, root_of(reader), NULL, NULL, &w, &e), 0);
        check_eq(uapi16_writer_write_file(w, a, &e), 0);
        check_eq(uapi16_writer_finish(w, &e), 0);
        w = uapi16_writer_free(w);
        read_only_copied = read_all(read_only_copy, &size);
        check_same(read_only_copied, size, read_only_text, strlen(read_only_text));
        check_eq(uapi16_file_object_set_read_only(a, UAPI16_READ_ONLY_UNSTATED), 0);

        /* A value the caller sets is its own, also the one the reader
         * filled in, and so is a label of the file system: each is written.
         * gptFlags have bit 0 set as well, which no field gives, so that the
         * writer does not leave them out. */
        check_eq(uapi16_file_object_set_gpt_flags(a, &flags), 0);
        check_stated(a, FEATURES(UAPI16_FEATURE_GPT_FLAGS));
        check_eq(uapi16_file_object_set_gpt_named_flags(a, named), 0);
        check_stated(a, FEATURES(UAPI16_FEATURE_GPT_FLAGS, UAPI16_FEATURE_GPT_FLAG_NO_AUTO));
        flags = UAPI16_GPT_FLAG_NO_AUTO | 1;
        check_eq(uapi16_file_object_set_gpt_flags(a, &flags), 0);
        check_eq(uapi16_file_object_set_gpt_named_flags(a, FLAGS(UAPI16_GPT_FLAG_NO_AUTO, flags)), 0);
        check_eq(uapi16_file_object_set_fs_label(root, ""), 0);
        check_stated(root, FEATURES(UAPI16_FEATURE_FS_LABEL));
        check_eq(set_root_features(root, features), 0);
        check_eq(uapi16_file_object_set_order(root, UAPI16_ORDER_NONE), 0);
        check_eq(new_and_begin(set, root, NULL, NULL, &w, &e), 0);
        check_eq(uapi16_writer_write_file(w, a, &e), 0);
        check_eq(uapi16_writer_finish(w, &e), 0);
        written = read_all(set, &size);
        check_same(written, size, set_text, strlen(set_text));
        check(!e);
}

/*
 * A flag that a reader filled in and that a caller hands back to the
 * setter counts as stated from then on, as one the caller sets. So a
 * caller puts in `stated` only the flags it means to state: a writer of a
 * manifest that does not record the feature of a flag handed back refuses
 * the object.
 */
static void test_handed_back_partitions(void) {
        static const char text[] =
                "\x1e{\"features\":[\"gpt-flag-grow-file-system\",\"gpt-flag-no-auto\"],"
                "\"mediaType\":\"application/vnd.uapi.16.manifest\"}\n"
                "\x1e{\"name\":\"a\"}\n"
                "\x1e{\"mediaType\":\"application/vnd.uapi.16.trailer\"}\n";
        static const char written_text[] =
                "\x1e{\"features\":[\"gpt-flag-no-auto\",\"gpt-label\"],"
                "\"mediaType\":\"application/vnd.uapi.16.manifest\"}\n"
                "\x1e{\"gptFlagNoAuto\":true,\"name\":\"a\"}\n"
                "\x1e{\"mediaType\":\"application/vnd.uapi.16.trailer\"}\n";
        const uint64_t both = UAPI16_GPT_FLAG_NO_AUTO | UAPI16_GPT_FLAG_GROW_FILE_SYSTEM;
        _cleanup_(closep) int fd = manifest_file(text), refused_to = scratch_file(), out = scratch_file();
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *root =
                make_root(FEATURES(UAPI16_FEATURE_GPT_FLAG_NO_AUTO, UAPI16_FEATURE_GPT_LABEL));
        _cleanup_(uapi16_writer_freep) uapi16_writer *w = NULL;
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *a = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        _cleanup_(freep) char *written = NULL;
        uapi16_flags_t named = FLAGS(77, 77);
        size_t size;
        int r;

        check_eq(uapi16_file_object_set_order(root, UAPI16_ORDER_NONE), 0);
        reader = open_reader(fd);
        a = next_object(reader, "a");
        check_ends(reader);

        /* The reader filled in both flags as cleared, which states neither
         * of them. */
        check_eq(uapi16_file_object_gpt_named_flags(a, &named), 0);
        check(named.stated == both && named.set == 0);
        check_stated(a, features_none());

        /* gptFlagNoAuto set, and both bits handed back, states both. A
         * manifest that does not record gptFlagGrowFileSystem refuses it. */
        named.set |= UAPI16_GPT_FLAG_NO_AUTO;
        check_eq(uapi16_file_object_set_gpt_named_flags(a, named), 0);
        check(states(a, UAPI16_FEATURE_GPT_FLAG_GROW_FILE_SYSTEM));
        check_stated(a, FEATURES(UAPI16_FEATURE_GPT_FLAG_NO_AUTO, UAPI16_FEATURE_GPT_FLAG_GROW_FILE_SYSTEM));
        check_eq(new_and_begin(refused_to, root, NULL, NULL, &w, &e), 0);
        r = uapi16_writer_write_file(w, a, &e);
        check_refused(r, &e, "unlistedFeature", "a", "gptFlagGrowFileSystem");
        w = uapi16_writer_free(w);

        /* gptFlagNoAuto alone states that flag alone, and is written. */
        check_eq(uapi16_file_object_set_gpt_named_flags(a, FLAGS(UAPI16_GPT_FLAG_NO_AUTO, UAPI16_GPT_FLAG_NO_AUTO)), 0);
        check_stated(a, FEATURES(UAPI16_FEATURE_GPT_FLAG_NO_AUTO));
        check_eq(new_and_begin(out, root, NULL, NULL, &w, &e), 0);
        check_eq(uapi16_writer_write_file(w, a, &e), 0);
        check_eq(uapi16_writer_finish(w, &e), 0);
        written = read_all(out, &size);
        check_same(written, size, written_text, strlen(written_text));
        check(!e);
}

/*
 * Where a manifest records gptFlags, a regular file without them has only
 * those flags set whose fields are true: the read-only state and the two
 * flags with a field of their own. A reader fills that in, which states no
 * feature, and the getter hands it out like any other value. A writer
 * leaves out gptFlags that have no other flags set, also those a caller
 * sets, and writes those that have more, and the next reader reads back
 * the same flags. Only a reader fills them in.
 */
static void test_default_partition_flags(void) {
        static const char text[] =
                "\x1e{\"features\":[\"gpt-flag-grow-file-system\",\"gpt-flag-no-auto\",\"gpt-flags\","
                "\"read-only\"],\"mediaType\":\"application/vnd.uapi.16.manifest\"}\n"
                "\x1e{\"name\":\"a\"}\n"
                "\x1e{\"name\":\"b\",\"readOnly\":true}\n"
                "\x1e{\"gptFlagNoAuto\":true,\"name\":\"c\"}\n"
                "\x1e{\"gptFlagGrowFileSystem\":true,\"name\":\"d\"}\n"
                "\x1e{\"gptFlagGrowFileSystem\":true,\"gptFlagNoAuto\":true,\"name\":\"e\",\"readOnly\":true}\n"
                "\x1e{\"gptFlags\":1152921504606846977,\"name\":\"f\",\"readOnly\":true}\n"
                "\x1e{\"gptFlagNoAuto\":true,\"gptFlags\":9223372036854775808,\"name\":\"g\"}\n"
                "\x1e{\"gptFlagGrowFileSystem\":false,\"gptFlagNoAuto\":true,\"name\":\"h\",\"readOnly\":true}\n"
                "\x1e{\"gptFlagNoAuto\":true,\"gptFlags\":10376293541461622784,\"name\":\"i\",\"readOnly\":true}\n"
                "\x1e{\"mediaType\":\"application/vnd.uapi.16.trailer\"}\n";
        /* The same without the gptFlags of "g" and "i", which have no other
         * flags set than those of their fields, and without the field of "h"
         * that is false. */
        static const char copy_text[] =
                "\x1e{\"features\":[\"gpt-flag-grow-file-system\",\"gpt-flag-no-auto\",\"gpt-flags\","
                "\"read-only\"],\"mediaType\":\"application/vnd.uapi.16.manifest\"}\n"
                "\x1e{\"name\":\"a\"}\n"
                "\x1e{\"name\":\"b\",\"readOnly\":true}\n"
                "\x1e{\"gptFlagNoAuto\":true,\"name\":\"c\"}\n"
                "\x1e{\"gptFlagGrowFileSystem\":true,\"name\":\"d\"}\n"
                "\x1e{\"gptFlagGrowFileSystem\":true,\"gptFlagNoAuto\":true,\"name\":\"e\",\"readOnly\":true}\n"
                "\x1e{\"gptFlags\":1152921504606846977,\"name\":\"f\",\"readOnly\":true}\n"
                "\x1e{\"gptFlagNoAuto\":true,\"name\":\"g\"}\n"
                "\x1e{\"gptFlagNoAuto\":true,\"name\":\"h\",\"readOnly\":true}\n"
                "\x1e{\"gptFlagNoAuto\":true,\"name\":\"i\",\"readOnly\":true}\n"
                "\x1e{\"mediaType\":\"application/vnd.uapi.16.trailer\"}\n";
        static const char set_text[] =
                "\x1e{\"features\":[\"gpt-flag-grow-file-system\",\"gpt-flag-no-auto\",\"gpt-flags\","
                "\"read-only\"],\"mediaType\":\"application/vnd.uapi.16.manifest\"}\n"
                "\x1e{\"name\":\"x\",\"readOnly\":true}\n"
                "\x1e{\"gptFlags\":1152921504606846977,\"name\":\"y\",\"readOnly\":true}\n"
                "\x1e{\"mediaType\":\"application/vnd.uapi.16.trailer\"}\n";
        static const struct {
                const char *name;
                uapi16_gpt_flags_t flags;
                bool stated;
        } files[] = {
                { "a", 0, false },
                { "b", UAPI16_GPT_FLAG_READ_ONLY, false },
                { "c", UAPI16_GPT_FLAG_NO_AUTO, false },
                { "d", UAPI16_GPT_FLAG_GROW_FILE_SYSTEM, false },
                { "e", UAPI16_GPT_FLAG_NO_AUTO | UAPI16_GPT_FLAG_GROW_FILE_SYSTEM | UAPI16_GPT_FLAG_READ_ONLY, false },
                { "f", UAPI16_GPT_FLAG_READ_ONLY | 1, true },
                { "g", UAPI16_GPT_FLAG_NO_AUTO, true },
                { "h", UAPI16_GPT_FLAG_NO_AUTO | UAPI16_GPT_FLAG_READ_ONLY, false },
                { "i", UAPI16_GPT_FLAG_NO_AUTO | UAPI16_GPT_FLAG_READ_ONLY, true },
        };
        _cleanup_(closep) int fd = manifest_file(text), copy = scratch_file(), set = scratch_file();
        _cleanup_(uapi16_writer_freep) uapi16_writer *w = NULL;
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *x = make_object("x"), *y = make_object("y");
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        _cleanup_(freep) char *copied = NULL, *written = NULL;
        uapi16_gpt_flags_t flags = 77;
        size_t size;
        int r;

        /* Each file has the flags of its fields, and "f", "g" and "i" the
         * gptFlags they state. Written back, "g" and "i" go without them. */
        reader = open_reader(fd);
        check_eq(new_and_begin(copy, root_of(reader), NULL, NULL, &w, &e), 0);
        for (size_t i = 0; i < ELEMENTSOF(files); i++) {
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *o = next_object(reader, files[i].name);

                check(GOT(uapi16_gpt_flags_t, uapi16_file_object_gpt_flags, o, 77) == files[i].flags);
                check_eq(states(o, UAPI16_FEATURE_GPT_FLAGS), files[i].stated);
                check_eq(uapi16_writer_write_file(w, o, &e), 0);
        }
        check_ends(reader);
        check_eq(uapi16_writer_finish(w, &e), 0);
        w = uapi16_writer_free(w);
        reader = uapi16_reader_free(reader);
        copied = read_all(copy, &size);
        check_same(copied, size, copy_text, strlen(copy_text));

        /* The next reader reads back the same flags. */
        reader = open_reader(copy);
        for (size_t i = 0; i < ELEMENTSOF(files); i++) {
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *o = next_object(reader, files[i].name);

                check(GOT(uapi16_gpt_flags_t, uapi16_file_object_gpt_flags, o, 77) == files[i].flags);
        }
        check_ends(reader);

        /* A read-only file that a caller makes has no gptFlags. Those it
         * is given go out where they have other flags set than the
         * read-only flag, and contradict it without that flag. */
        check_eq(uapi16_file_object_set_read_only(x, UAPI16_READ_ONLY_YES), 0);
        check_eq(uapi16_file_object_gpt_flags(x, &flags), -ENODATA);
        check_eq(flags, 77);
        flags = UAPI16_GPT_FLAG_READ_ONLY;
        check_eq(uapi16_file_object_set_gpt_flags(x, &flags), 0);
        check_eq(uapi16_file_object_set_read_only(y, UAPI16_READ_ONLY_YES), 0);
        flags = 0;
        check_eq(uapi16_file_object_set_gpt_flags(y, &flags), 0);
        check_eq(new_and_begin(set, root_of(reader), NULL, NULL, &w, &e), 0);
        check_eq(uapi16_writer_write_file(w, x, &e), 0);
        r = uapi16_writer_write_file(w, y, &e);
        check_refused(r, &e, "contradiction", "y", "gptFlags");
        flags = UAPI16_GPT_FLAG_READ_ONLY | 1;
        check_eq(uapi16_file_object_set_gpt_flags(y, &flags), 0);
        check_eq(uapi16_writer_write_file(w, y, &e), 0);
        check_eq(uapi16_writer_finish(w, &e), 0);
        written = read_all(set, &size);
        check_same(written, size, set_text, strlen(set_text));
        check(!e);
}

/*
 * Retained for a manifest that records gptFlags alone, a read-only
 * partition keeps its read-only flag: gptFlags that a reader filled in
 * keep the flag of the read-only state that the call removes, and count
 * as stated from then on. That holds whether the manifest that was read
 * stated gptFlags or not, and where the caller set the read-only state
 * after the reader filled them in. A writer writes them. A regular file
 * made a directory has no gptFlags to keep.
 */
static void test_retained_partition_flags(void) {
        static const char stated_text[] =
                "\x1e{\"features\":[\"gpt-flags\",\"read-only\"],"
                "\"mediaType\":\"application/vnd.uapi.16.manifest\"}\n"
                "\x1e{\"gptFlags\":1152921504606846976,\"name\":\"x\",\"readOnly\":true}\n"
                "\x1e{\"mediaType\":\"application/vnd.uapi.16.trailer\"}\n";
        static const char filled_in_text[] =
                "\x1e{\"features\":[\"gpt-flags\",\"read-only\"],"
                "\"mediaType\":\"application/vnd.uapi.16.manifest\"}\n"
                "\x1e{\"name\":\"x\",\"readOnly\":true}\n"
                "\x1e{\"mediaType\":\"application/vnd.uapi.16.trailer\"}\n";
        static const char plain_text[] =
                "\x1e{\"features\":[\"gpt-flags\",\"read-only\"],"
                "\"mediaType\":\"application/vnd.uapi.16.manifest\"}\n"
                "\x1e{\"name\":\"x\"}\n"
                "\x1e{\"mediaType\":\"application/vnd.uapi.16.trailer\"}\n";
        static const char kept_text[] =
                "\x1e{\"features\":[\"gpt-flags\"],\"mediaType\":\"application/vnd.uapi.16.manifest\"}\n"
                "\x1e{\"gptFlags\":1152921504606846976,\"name\":\"x\"}\n"
                "\x1e{\"mediaType\":\"application/vnd.uapi.16.trailer\"}\n";
        static const char directory_text[] =
                "\x1e{\"features\":[\"gpt-flags\"],\"mediaType\":\"application/vnd.uapi.16.manifest\"}\n"
                "\x1e{\"name\":\"x\",\"type\":\"dir\"}\n"
                "\x1e{\"mediaType\":\"application/vnd.uapi.16.trailer\"}\n";
        static const struct {
                const char *text;
                bool set_read_only, stated;
        } manifests[] = {
                { stated_text, false, true },
                { filled_in_text, false, false },
                { plain_text, true, false },
        };
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *root = make_root(FEATURES(UAPI16_FEATURE_GPT_FLAGS));
        _cleanup_(closep) int directory_fd = manifest_file(filled_in_text), directory_out = scratch_file();
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *directory = NULL;
        _cleanup_(uapi16_writer_freep) uapi16_writer *w = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        _cleanup_(freep) char *written = NULL;
        uapi16_gpt_flags_t flags = 77;
        size_t size;

        check_eq(uapi16_file_object_set_order(root, UAPI16_ORDER_NONE), 0);
        for (size_t i = 0; i < ELEMENTSOF(manifests); i++) {
                _cleanup_(closep) int fd = manifest_file(manifests[i].text), out = scratch_file();
                _cleanup_(uapi16_reader_freep) uapi16_reader *r = open_reader(fd);
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *x = next_object(r, "x");
                _cleanup_(uapi16_writer_freep) uapi16_writer *writer = NULL;
                _cleanup_(freep) char *output = NULL;

                check_eq(states(x, UAPI16_FEATURE_GPT_FLAGS), manifests[i].stated);
                if (manifests[i].set_read_only)
                        check_eq(uapi16_file_object_set_read_only(x, UAPI16_READ_ONLY_YES), 0);
                check_eq(retain_features(x, FEATURES(UAPI16_FEATURE_GPT_FLAGS)), 0);
                check_eq(uapi16_file_object_gpt_flags(x, &flags), 0);
                check(flags == UAPI16_GPT_FLAG_READ_ONLY);
                check(states(x, UAPI16_FEATURE_GPT_FLAGS));
                check_eq(new_and_begin(out, root, NULL, NULL, &writer, &e), 0);
                check_eq(uapi16_writer_write_file(writer, x, &e), 0);
                check_eq(uapi16_writer_finish(writer, &e), 0);
                output = read_all(out, &size);
                check_same(output, size, kept_text, strlen(kept_text));
        }

        /* The gptFlags that a reader filled in on a file it made a directory
         * stay as they are, and the writer leaves them out. */
        reader = open_reader(directory_fd);
        directory = next_object(reader, "x");
        check_eq(uapi16_file_object_set_type(directory, S_IFDIR), 0);
        check_eq(retain_features(directory, FEATURES(UAPI16_FEATURE_GPT_FLAGS)), 0);
        check(!states(directory, UAPI16_FEATURE_GPT_FLAGS));
        check_eq(new_and_begin(directory_out, root, NULL, NULL, &w, &e), 0);
        check_eq(uapi16_writer_write_file(w, directory, &e), 0);
        check_eq(uapi16_writer_finish(w, &e), 0);
        written = read_all(directory_out, &size);
        check_same(written, size, directory_text, strlen(directory_text));
        check(!e);
}

/*
 * A writer takes the file objects of a caller in any order and lists them
 * in the order of the manifest, with the directories that were not added.
 * It keeps a copy of each. The names of one file carry one token of the
 * caller, and the manifest numbers the files itself. What a reader reads
 * back is what the objects said, field by field.
 */
static void test_added_objects(void) {
        const features_t features = FEATURES(DEFAULT_FEATURES, UAPI16_FEATURE_MTIME,
                                                  UAPI16_FEATURE_USER_NAME,
                                                  UAPI16_FEATURE_GROUP_NAME);
        /* Those of them that a regular file has fields of: all but the
         * targets of symbolic links and the numbers of device nodes. */
        const features_t regular_file_features = FEATURES(UAPI16_FEATURE_MODE, UAPI16_FEATURE_UID,
                                                          UAPI16_FEATURE_GID, UAPI16_FEATURE_SIZE,
                                                          UAPI16_FEATURE_SHA256,
                                                          UAPI16_FEATURE_HARDLINK,
                                                          UAPI16_FEATURE_MTIME,
                                                          UAPI16_FEATURE_USER_NAME,
                                                          UAPI16_FEATURE_GROUP_NAME);
        static const uint64_t mtime = UINT64_C(1700000000123456789);
        _cleanup_(closep) int fd = scratch_file();
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *w = NULL;
        _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *report = NULL;
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *tool = make_hello("usr/bin/tool");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *alias = make_object("usr/bin/alias");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *bin = make_object("usr/bin");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *usr = make_object("usr");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *null = make_object("dev/null");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *fifo = make_object("run/fifo");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *second = make_object("z-second");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *wrong = make_hello("wrong");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *unlisted = make_object("unlisted");
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        _cleanup_(freep) char *listed = NULL;
        size_t listed_size;
        int r;

        check_eq(set_features(o, features), 0);
        check_eq(uapi16_manifest_writer_open(o, fd, &w, &e), 0);

        /* A regular file with what a manifest says of one, whose data is
         * in a file of another name. It is added first, and its directory
         * after it. */
        check_eq(uapi16_file_object_set_mode(tool, 0755), 0);
        check_eq(uapi16_file_object_set_uid(tool, 0), 0);
        check_eq(uapi16_file_object_set_gid(tool, 12), 0);
        check_eq(uapi16_file_object_set_user_name(tool, "root"), 0);
        check_eq(uapi16_file_object_set_group_name(tool, "staff"), 0);
        check_eq(uapi16_file_object_set_mtime_nsec(tool, mtime), 0);
        check_eq(set_contents_file(tool, "blobs/2cf24dba", &e), 0);
        check_eq(uapi16_file_object_set_inode_token(tool, 700), 0);
        check_eq(uapi16_manifest_writer_add_object(w, tool, &e), 0);

        /* A file with the token of another one that says something else
         * of it is no name of that file. The error names the first name of
         * the token, and the writer is as it was. */
        check_eq(uapi16_file_object_set_inode_token(wrong, 700), 0);
        r = uapi16_manifest_writer_add_object(w, wrong, &e);
        check_error(r, e, UAPI16_ERROR_HARDLINK_MISMATCH, ESTALE, "wrong", CHECK_HARDLINK_PATH);
        check_str(uapi16_error_hardlink_path(e), "usr/bin/tool");
        e = uapi16_error_free(e);
        check_eq(uapi16_manifest_writer_add_object(w, wrong, NULL), -ESTALE);

        /* Another file with two names, which come in the other order. */
        check_eq(uapi16_file_object_set_size(second, 3), 0);
        check_eq(uapi16_file_object_set_inode_token(second, 9), 0);
        check_eq(uapi16_manifest_writer_add_object(w, second, &e), 0);

        /* A symbolic link, a device node and a FIFO. */
        check_eq(uapi16_file_object_set_type(alias, S_IFLNK), 0);
        check_eq(uapi16_file_object_set_symlink_target(alias, "tool", 4), 0);
        check_eq(uapi16_file_object_set_size(alias, 4), 0);
        check_eq(uapi16_manifest_writer_add_object(w, alias, &e), 0);
        check_eq(uapi16_file_object_set_type(null, S_IFCHR), 0);
        check_eq(uapi16_file_object_set_mode(null, 0666), 0);
        check_eq(uapi16_file_object_set_major(null, 1), 0);
        check_eq(uapi16_file_object_set_minor(null, 3), 0);
        check_eq(uapi16_manifest_writer_add_object(w, null, &e), 0);
        check_eq(uapi16_file_object_set_type(fifo, S_IFIFO), 0);
        check_eq(uapi16_file_object_set_mode(fifo, 0600), 0);
        check_eq(uapi16_manifest_writer_add_object(w, fifo, &e), 0);

        /* The second name of the first file is the same object under the
         * next name. The writer has a copy of what it was given: the
         * object changes after that, and is freed. */
        check_eq(uapi16_file_object_set_name(tool, "usr/libexec/tool", &e), 0);
        check_eq(uapi16_manifest_writer_add_object(w, tool, &e), 0);
        check_eq(uapi16_file_object_set_name(tool, "changed", &e), 0);
        check_eq(uapi16_file_object_set_mode(tool, 0600), 0);
        check_eq(uapi16_file_object_set_size(tool, 6), 0);
        tool = uapi16_file_object_free(tool);

        /* An object that is refused is not added: one with a field of a
         * feature the manifest does not record. */
        check_eq(uapi16_file_object_set_read_only(unlisted, UAPI16_READ_ONLY_NO), 0);
        r = uapi16_manifest_writer_add_object(w, unlisted, &e);
        check_refused(r, &e, "unlistedFeature", "unlisted", "readOnly");
        check_eq(uapi16_manifest_writer_add_object(w, unlisted, NULL), -EBADMSG);

        /* Directories, after what is in them. An object that is equal to
         * one that was added is no other object, and the first object of a
         * directory says what the directory is like. */
        check_eq(uapi16_file_object_set_type(usr, S_IFDIR), 0);
        check_eq(uapi16_file_object_set_mode(usr, 0755), 0);
        check_eq(uapi16_manifest_writer_add_object(w, usr, &e), 0);
        check_eq(uapi16_manifest_writer_add_object(w, usr, &e), 0);
        check_eq(uapi16_manifest_writer_add_object(w, null, &e), 0);
        check_eq(uapi16_file_object_set_type(bin, S_IFDIR), 0);
        check_eq(uapi16_file_object_set_mode(bin, 0751), 0);
        check_eq(uapi16_manifest_writer_add_object(w, bin, &e), 0);
        check_eq(uapi16_file_object_set_mode(bin, 0700), 0);
        check_eq(uapi16_manifest_writer_add_object(w, bin, &e), 0);

        /* The first name of the second file comes last. */
        check_eq(uapi16_file_object_set_name(second, "b-first", &e), 0);
        check_eq(uapi16_manifest_writer_add_object(w, second, &e), 0);
        check(!e);

        /* Nothing is written before the writer finishes. Its report counts
         * every object, the directories that were not added among them:
         * the root, dev, run and usr/libexec. */
        check_eq(size_of(fd), 0);
        check_eq(uapi16_manifest_writer_finish(w, &report, &e), 0);
        check_eq(files_of(report), 4);
        check_eq(directories_of(report), 6);
        check_eq(others_of(report), 3);
        check_eq(bytes_of(report), 16);
        w = uapi16_manifest_writer_free(w);
        listed = read_all(fd, &listed_size);
        check_manifest(listed, listed_size);
        check(strstr(listed, "\"file\":\"blobs/2cf24dba\""));
        check(!strstr(listed, "wrong") && !strstr(listed, "unlisted") && !strstr(listed, "changed"));

        /* A reader reads back what the objects said. The root says
         * nothing, as no object was added for it. */
        reader = open_reader(fd);
        check_recorded(root_of(reader), features);
        check_eq(order_of(root_of(reader)), UAPI16_ORDER_CODEPOINT);
        check_stated(root_of(reader), features_none());
        {
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *got = next_object(reader, "b-first");
                uapi16_inode_token_t token = 0;
                uint64_t size = 0;

                /* The file that comes first in the manifest is its first
                 * file with more than one name. */
                check_eq(type_of(got), S_IFREG);
                check_eq(uapi16_file_object_size(got, &size), 0);
                check_eq(size, 3);
                check_eq(uapi16_file_object_inode_token(got, &token), 0);
                check_eq(token, 1);
                check_stated(got, FEATURES(UAPI16_FEATURE_SIZE, UAPI16_FEATURE_HARDLINK));
        }
        {
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *got = next_object(reader, "dev");
                uint32_t mode = 77;

                /* A directory that was not added says nothing but that it
                 * is one. */
                check_eq(type_of(got), S_IFDIR);
                check_eq(uapi16_file_object_mode(got, &mode), -ENODATA);
                check_eq(mode, 77);
                check_stated(got, features_none());
        }
        {
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *got =
                        next_object(reader, "dev/null");
                uint64_t major = 0, minor = 0, size = 77;
                uint32_t mode = 0;

                check_eq(type_of(got), S_IFCHR);
                check_eq(uapi16_file_object_mode(got, &mode), 0);
                check_eq(mode, 0666);
                check_eq(uapi16_file_object_major(got, &major), 0);
                check_eq(major, 1);
                check_eq(uapi16_file_object_minor(got, &minor), 0);
                check_eq(minor, 3);
                check_eq(uapi16_file_object_size(got, &size), -ENODATA);
                check_eq(source_kind_of(got), NO_SOURCE);
                check_stated(got, FEATURES(UAPI16_FEATURE_MODE, UAPI16_FEATURE_DEVICE));
        }
        {
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *run = next_object(reader, "run");
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *got =
                        next_object(reader, "run/fifo");
                uint32_t mode = 0;

                check_eq(type_of(run), S_IFDIR);
                check_eq(type_of(got), S_IFIFO);
                check_eq(uapi16_file_object_mode(got, &mode), 0);
                check_eq(mode, 0600);
        }
        {
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *got = next_object(reader, "usr");
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *first =
                        next_object(reader, "usr/bin");
                uint32_t mode = 0;

                /* The directory that was added twice is what its first
                 * object said. */
                check_eq(type_of(got), S_IFDIR);
                check_eq(uapi16_file_object_mode(got, &mode), 0);
                check_eq(mode, 0755);
                check_eq(type_of(first), S_IFDIR);
                check_eq(uapi16_file_object_mode(first, &mode), 0);
                check_eq(mode, 0751);
        }
        {
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *got =
                        next_object(reader, "usr/bin/alias");
                uint64_t size = 0;
                uint32_t mode = 77;
                size_t target_size = 0;
                const void *target;

                check_eq(type_of(got), S_IFLNK);
                target = literal_of(got, &target_size);
                check_same(target, target_size, "tool", 4);
                check_eq(source_kind_of(got), UAPI16_SOURCE_KIND_LITERAL);
                check_eq(uapi16_file_object_size(got, &size), 0);
                check_eq(size, 4);
                check_eq(uapi16_file_object_mode(got, &mode), -ENODATA);
                check_stated(got, FEATURES(UAPI16_FEATURE_SIZE, UAPI16_FEATURE_SYMLINK));
        }
        for (size_t i = 0; i < 2; i++) {
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *plain = NULL, *got = NULL;
                uapi16_sha256_digest_t hash;
                uapi16_inode_token_t token = 0;
                uint64_t size = 0, time = 0;
                uint32_t mode = 0, uid = 77, gid = 0;

                /* The two names of the first file say the same, as they
                 * were added: with what the object said then, and with the
                 * number the manifest gave the file. */
                if (i == 1)
                        plain = next_object(reader, "usr/libexec");
                got = next_object(reader, i == 0 ? "usr/bin/tool" : "usr/libexec/tool");
                check_eq(type_of(got), S_IFREG);
                check_eq(uapi16_file_object_mode(got, &mode), 0);
                check_eq(mode, 0755);
                check_eq(uapi16_file_object_uid(got, &uid), 0);
                check_eq(uid, 0);
                check_eq(uapi16_file_object_gid(got, &gid), 0);
                check_eq(gid, 12);
                check_str(user_name_of(got), "root");
                check_str(group_name_of(got), "staff");
                check_eq(uapi16_file_object_mtime_nsec(got, &time), 0);
                check_eq(time, mtime);
                check_eq(uapi16_file_object_size(got, &size), 0);
                check_eq(size, 5);
                check_eq(uapi16_file_object_sha256(got, &hash), 0);
                check_hash(&hash, SHA256_OF_HELLO);
                check_eq(uapi16_file_object_inode_token(got, &token), 0);
                check_eq(token, 2);
                check_eq(source_kind_of(got), UAPI16_SOURCE_KIND_FILE);
                check(!literal_of(got, NULL));
                check_stated(got, regular_file_features);
        }
        {
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *got =
                        next_object(reader, "z-second");
                uapi16_inode_token_t token = 0;

                check_eq(uapi16_file_object_inode_token(got, &token), 0);
                check_eq(token, 1);
        }
        check_ends(reader);
        check(!e);
}

/*
 * An object that a writer refuses leaves the writer as it was: what it
 * writes then is what a writer writes that was never given the object.
 */
static void test_refused_objects(void) {
        const features_t without_modes = FEATURES(UAPI16_FEATURE_SIZE, UAPI16_FEATURE_SHA256,
                                                       UAPI16_FEATURE_HARDLINK,
                                                       UAPI16_FEATURE_SYMLINK);
        _cleanup_(closep) int fd = scratch_file(), clean = scratch_file();
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *w = NULL, *never = NULL;
        _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *report = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *kept = make_hello("kept");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *linked = make_hello("linked");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *refused = make_object("refused");
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        _cleanup_(freep) char *written = NULL, *expected = NULL;
        size_t written_size, expected_size;
        uint64_t record = 77;
        int r;

        /* A manifest that records sizes and hashes, hard links and the
         * targets of symbolic links, and no access modes. */
        check_eq(set_features(o, without_modes), 0);
        check_eq(uapi16_manifest_writer_open(o, fd, &w, &e), 0);
        check_eq(uapi16_manifest_writer_open(o, clean, &never, &e), 0);
        check_eq(uapi16_file_object_set_inode_token(linked, 5), 0);
        check_eq(uapi16_manifest_writer_add_object(w, kept, &e), 0);
        check_eq(uapi16_manifest_writer_add_object(w, linked, &e), 0);
        check_eq(uapi16_manifest_writer_add_object(never, kept, &e), 0);
        check_eq(uapi16_manifest_writer_add_object(never, linked, &e), 0);

        /* A mode, which the manifest does not record. */
        check_eq(uapi16_file_object_set_mode(refused, 0644), 0);
        r = uapi16_manifest_writer_add_object(w, refused, &e);
        check_eq(uapi16_error_record_number(e, &record), -ENODATA);
        check_refused(r, &e, "unlistedFeature", "refused", "mode");

        /* A symbolic link without its target, which the manifest
         * records. */
        refused = uapi16_file_object_free(refused);
        refused = make_object("refused");
        check_eq(uapi16_file_object_set_type(refused, S_IFLNK), 0);
        r = uapi16_manifest_writer_add_object(w, refused, &e);
        check_refused(r, &e, "noTarget", "refused", NULL);

        /* A size on a FIFO, which has no data. */
        check_eq(uapi16_file_object_set_type(refused, S_IFIFO), 0);
        check_eq(uapi16_file_object_set_size(refused, 1), 0);
        r = uapi16_manifest_writer_add_object(w, refused, &e);
        check_refused(r, &e, "fieldNotPermitted", "refused", "size");

        /* A name of the file of a token that does not say what its first
         * name said, and so is no name of it. */
        check_eq(uapi16_file_object_set_name(linked, "refused", &e), 0);
        check_eq(uapi16_file_object_set_size(linked, 6), 0);
        r = uapi16_manifest_writer_add_object(w, linked, &e);
        check_error(r, e, UAPI16_ERROR_HARDLINK_MISMATCH, ESTALE, "refused", CHECK_HARDLINK_PATH);
        check_str(uapi16_error_hardlink_path(e), "linked");
        e = uapi16_error_free(e);

        check_eq(uapi16_manifest_writer_finish(w, &report, &e), 0);
        check_eq(files_of(report), 2);
        check_eq(others_of(report), 0);
        check_eq(uapi16_manifest_writer_finish(never, NULL, &e), 0);
        w = uapi16_manifest_writer_free(w);
        never = uapi16_manifest_writer_free(never);
        written = read_all(fd, &written_size);
        expected = read_all(clean, &expected_size);
        check_manifest(written, written_size);
        check_same(written, written_size, expected, expected_size);
        check(!strstr(written, "refused"));
        check(!e);
}

/* A writer of records writes nothing until it began: the calls that write
 * fail with UAPI16_ERROR_INVALID_ARGUMENT before that, and change nothing,
 * but for a finish, which ends the writer whatever it returns. Its
 * configuration comes before. It begins once, with a root, which its
 * callback gets as well, or behind a signed part, which a writer with a
 * callback can't, as the callback would get nothing, and a root it refuses
 * leaves it as it was. */
static void test_writer_begins(void) {
        _cleanup_(closep) int fd = scratch_file(), other = scratch_file();
        _cleanup_(uapi16_writer_freep) uapi16_writer *w = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *a = make_object("a"), *refused = make_object("");
        _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *pkcs7 = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        struct pieces taken = { .size = 0 };

        check_eq(uapi16_signature_object_new("pkcs7", &pkcs7), 0);
        check_misuse(uapi16_writer_open(-1, &w, &e), &e, EBADF);
        check_misuse(uapi16_writer_open(fd, NULL, &e), &e, EINVAL);
        check_misuse(uapi16_writer_begin(NULL, NULL, &e), &e, EINVAL);
        check_misuse(uapi16_writer_begin_signatures(NULL, &e), &e, EINVAL);

        /* Nothing is written before it began. */
        check_eq(uapi16_writer_open(fd, &w, &e), 0);
        check_eq(uapi16_writer_set_signed_part_fn(w, keep_piece, &taken), 0);
        check_misuse(uapi16_writer_write_file(w, a, &e), &e, EINVAL);
        check_misuse(uapi16_writer_write_signature(w, pkcs7, &e), &e, EINVAL);
        check_eq(uapi16_writer_set_max_signatures(w, 1), 0);
        check_eq(size_of(fd), 0);
        /* A root it refuses is not written: a device number is for a
         * device. */
        check_eq(uapi16_file_object_set_minor(refused, 1), 0);
        check_eq(uapi16_writer_begin(w, refused, &e), -EBADMSG);
        e = uapi16_error_free(e);
        check_eq(size_of(fd), 0);
        check_eq(taken.size, 0);
        check_eq(uapi16_writer_begin(w, NULL, &e), 0);
        check(size_of(fd) > 0);
        check_eq(taken.size, size_of(fd));
        /* It begins once. */
        check_misuse(uapi16_writer_begin(w, NULL, &e), &e, EINVAL);
        check_misuse(uapi16_writer_begin_signatures(w, &e), &e, EINVAL);
        check_eq(uapi16_writer_write_file(w, a, &e), 0);
        check_eq(uapi16_writer_write_signature(w, pkcs7, &e), 0);
        check_eq(uapi16_writer_finish(w, &e), 0);
        w = uapi16_writer_free(w);

        /* Behind a signed part, once, and not with a callback, which would
         * get nothing. */
        check_eq(uapi16_writer_open(other, &w, &e), 0);
        check_eq(uapi16_writer_set_signed_part_fn(w, keep_piece, &taken), 0);
        check_misuse(uapi16_writer_begin_signatures(w, &e), &e, EINVAL);
        w = uapi16_writer_free(w);
        check_eq(uapi16_writer_open(other, &w, &e), 0);
        check_eq(uapi16_writer_begin_signatures(w, &e), 0);
        check_misuse(uapi16_writer_begin_signatures(w, &e), &e, EINVAL);
        check_misuse(uapi16_writer_begin(w, NULL, &e), &e, EINVAL);
        w = uapi16_writer_free(w);

        /* A finish of a writer that did not begin fails, and ends it. */
        check_eq(uapi16_writer_open(other, &w, &e), 0);
        check_misuse(uapi16_writer_finish(w, &e), &e, EINVAL);
        check_eq(uapi16_writer_finish(w, NULL), -EINVAL);
        check_ended(uapi16_writer_begin(w, NULL, &e), &e);
        check_eq(uapi16_writer_set_max_signatures(w, 1), -ESTALE);
        w = uapi16_writer_free(w);
        check_eq(uapi16_writer_open(other, &w, &e), 0);
        check_misuse(uapi16_writer_finish_unsigned(w, &e), &e, EINVAL);
        check_ended(uapi16_writer_begin_signatures(w, &e), &e);
        check_eq(size_of(other), 0);
}

/*
 * The writer of records begins a manifest with the features and the order
 * of its options, and writes every record before its call returns. It
 * refuses a file object that is not where the manifest has it, and goes
 * on. It takes no file object after a signature object, and nothing once
 * it is finished. What it writes is byte for byte what a writer writes for
 * the same objects, and a reader reads it.
 */
static void test_records(void) {
        static const int no_descriptors[] = { -1, AT_FDCWD, INT_MIN };
        static const char data[] = { 's', 0, (char) 0xff, 'g' };
        _cleanup_(closep) int written = scratch_file(), listed = scratch_file(), unfinished = scratch_file();
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_writer_freep) uapi16_writer *w = NULL, *none = NULL;
        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *listing = NULL;
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *a = make_object("a");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *file = make_hello("a/file");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *x = make_object("a/x");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *b = make_object("a-b");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *m = make_object("m");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *refused = make_object("zz/x");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *got = NULL;
        _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *openpgp = NULL, *pkcs7 = NULL,
                                                                         *signature = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        _cleanup_(freep) char *records = NULL, *expected = NULL;
        size_t records_size, expected_size, before, signed_size, size = 0;
        struct pieces taken = { .size = 0 };
        uapi16_sha256_digest_t hash;
        uapi16_inode_token_t token = 0;
        uint64_t number = 0;
        const void *bytes;
        int r;

        check_eq(uapi16_file_object_set_type(a, S_IFDIR), 0);
        check_eq(uapi16_file_object_set_mode(a, 0755), 0);
        check_eq(uapi16_file_object_set_mode(file, 0644), 0);
        check_eq(uapi16_file_object_set_uid(file, 1), 0);
        check_eq(uapi16_file_object_set_gid(file, 2), 0);
        check_eq(uapi16_file_object_set_type(x, S_IFLNK), 0);
        check_eq(uapi16_file_object_set_symlink_target(x, "file", 4), 0);
        check_eq(uapi16_file_object_set_size(b, 0), 0);
        check_eq(uapi16_signature_object_new("openpgp", &openpgp), 0);
        check_eq(uapi16_signature_object_set_key(openpgp, "\x01\xab", 2), 0);
        check_eq(uapi16_signature_object_set_data(openpgp, data, sizeof(data)), 0);
        check_eq(uapi16_signature_object_new("pkcs7", &pkcs7), 0);

        /* A writer of records needs a descriptor and a pointer to be stored
         * in, and no call that is not valid writes anything. */
        check_misuse(new_and_begin(written, NULL, NULL, NULL, NULL, &e), &e, EINVAL);
        check_eq(new_and_begin(written, NULL, NULL, NULL, NULL, NULL), -EINVAL);
        for (size_t i = 0; i < ELEMENTSOF(no_descriptors); i++)
                check_misuse(new_and_begin(no_descriptors[i], NULL, NULL, NULL, &none, &e), &e, EBADF);
        check(!none);
        check_eq(size_of(written), 0);
        check(!uapi16_writer_free(NULL));

        /* It begins with the root, a new one here, which says nothing but
         * what a new root says: the default features and the code point
         * order. */
        check_eq(new_and_begin(written, NULL, NULL, NULL, &w, &e), 0);
        check(w && !e);
        before = size_of(written);
        check(before > 0);
        check_misuse(uapi16_writer_write_file(NULL, a, &e), &e, EINVAL);
        check_misuse(uapi16_writer_write_file(w, NULL, &e), &e, EINVAL);
        check_misuse(uapi16_writer_write_signature(NULL, openpgp, &e), &e, EINVAL);
        check_misuse(uapi16_writer_write_signature(w, NULL, &e), &e, EINVAL);
        check_misuse(uapi16_writer_finish(NULL, &e), &e, EINVAL);
        check_eq(uapi16_writer_write_file(NULL, a, NULL), -EINVAL);
        check_eq(uapi16_writer_write_file(w, NULL, NULL), -EINVAL);
        check_eq(uapi16_writer_write_signature(NULL, openpgp, NULL), -EINVAL);
        check_eq(uapi16_writer_write_signature(w, NULL, NULL), -EINVAL);
        check_eq(uapi16_writer_finish(NULL, NULL), -EINVAL);
        check_eq(size_of(written), before);

        /* A file object whose directory was not written is not where the
         * manifest has it. It is not written, and the writer goes on. */
        r = uapi16_writer_write_file(w, file, &e);
        check_refused(r, &e, "misplaced", "a/file", NULL);
        check_eq(uapi16_writer_write_file(w, file, NULL), -EBADMSG);
        check_eq(size_of(written), before);

        /* The file objects in the order of the manifest: a directory, what
         * is in it, and what comes after it. The two names of one file
         * carry the number of the file, which the caller gives it. Every
         * record is written before its call returns. */
        check_eq(uapi16_writer_write_file(w, a, &e), 0);
        check(size_of(written) > before);
        before = size_of(written);
        check_eq(uapi16_file_object_set_inode_token(file, 1), 0);
        check_eq(uapi16_writer_write_file(w, file, &e), 0);
        check(size_of(written) > before);
        check_eq(uapi16_writer_write_file(w, x, &e), 0);
        check_eq(uapi16_writer_write_file(w, b, &e), 0);
        check_eq(uapi16_file_object_set_name(file, "link", &e), 0);
        check_eq(uapi16_writer_write_file(w, file, &e), 0);
        before = size_of(written);

        /* What is refused, each for its rule: a file in a directory that
         * is not there, one in a directory whose files have ended, one
         * that comes before the last one, and one with a field of a
         * feature the manifest does not record. */
        r = uapi16_writer_write_file(w, refused, &e);
        check_refused(r, &e, "misplaced", "zz/x", NULL);
        check_eq(uapi16_file_object_set_name(refused, "a/late", &e), 0);
        r = uapi16_writer_write_file(w, refused, &e);
        check_refused(r, &e, "misplaced", "a/late", NULL);
        check_eq(uapi16_file_object_set_name(refused, "b", &e), 0);
        r = uapi16_writer_write_file(w, refused, &e);
        check_refused(r, &e, "outOfOrder", "b", NULL);
        check_eq(uapi16_file_object_set_name(refused, "unlisted", &e), 0);
        check_eq(uapi16_file_object_set_mtime_nsec(refused, 1), 0);
        r = uapi16_writer_write_file(w, refused, &e);
        check_refused(r, &e, "unlistedFeature", "unlisted", "mTimeNSec");
        check_eq(size_of(written), before);
        check_eq(uapi16_writer_write_file(w, m, &e), 0);
        check(size_of(written) > before);

        /* A signature object signs what was written before the first of
         * them. No file object can follow one, and another signature
         * object can. */
        signed_size = size_of(written);
        check_eq(uapi16_writer_write_signature(w, openpgp, &e), 0);
        before = size_of(written);
        check(before > signed_size);
        check_eq(uapi16_file_object_set_name(m, "n", &e), 0);
        r = uapi16_writer_write_file(w, m, &e);
        check_refused(r, &e, "fileAfterSignature", "n", NULL);
        check_eq(size_of(written), before);
        check_eq(uapi16_writer_write_signature(w, pkcs7, &e), 0);
        check(size_of(written) > before);
        before = size_of(written);

        /* The trailer ends the manifest, and the writer takes nothing
         * more. A finish again writes nothing and succeeds as the first
         * did. A call that is not valid fails for that still. */
        check_eq(uapi16_writer_finish(w, &e), 0);
        check_eq(size_of(written), before + strlen(TRAILER));
        check_ended(uapi16_writer_write_file(w, m, &e), &e);
        check_ended(uapi16_writer_write_signature(w, pkcs7, &e), &e);
        check_eq(uapi16_writer_finish(w, &e), 0);
        check_eq(uapi16_writer_write_file(w, m, NULL), -ESTALE);
        check_eq(uapi16_writer_write_signature(w, pkcs7, NULL), -ESTALE);
        check_eq(uapi16_writer_finish(w, NULL), 0);
        check_misuse(uapi16_writer_write_file(w, NULL, &e), &e, EINVAL);
        check_misuse(uapi16_writer_write_signature(w, NULL, &e), &e, EINVAL);
        check_eq(size_of(written), before + strlen(TRAILER));
        w = uapi16_writer_free(w);
        check(!w);
        records = read_all(written, &records_size);
        check_manifest(records, records_size);

        /* A writer that is given the same file objects in another order,
         * with a number of the caller for the file with two names, writes
         * the same records. */
        check_eq(uapi16_manifest_writer_open(o, listed, &listing, &e), 0);
        check_eq(uapi16_file_object_set_name(m, "m", &e), 0);
        check_eq(uapi16_file_object_set_inode_token(file, 42), 0);
        check_eq(uapi16_manifest_writer_add_object(listing, m, &e), 0);
        check_eq(uapi16_manifest_writer_add_object(listing, file, &e), 0);
        check_eq(uapi16_manifest_writer_add_object(listing, b, &e), 0);
        check_eq(uapi16_manifest_writer_add_object(listing, x, &e), 0);
        check_eq(uapi16_file_object_set_name(file, "a/file", &e), 0);
        check_eq(uapi16_manifest_writer_add_object(listing, file, &e), 0);
        check_eq(uapi16_manifest_writer_add_object(listing, a, &e), 0);
        check_eq(uapi16_manifest_writer_finish(listing, NULL, &e), 0);
        listing = uapi16_manifest_writer_free(listing);
        expected = read_all(listed, &expected_size);
        check_eq(expected_size, signed_size + strlen(TRAILER));
        check_eq(memcmp(records, expected, signed_size), 0);
        check_manifest(expected, expected_size);

        /* A reader reads the file objects, and then the signature objects
         * with what they sign: all that was written before the first of
         * them. */
        check_eq(lseek(written, 0, SEEK_SET), 0);
        check_eq(uapi16_reader_open(written, &reader, NULL), 0);
        check_eq(uapi16_reader_set_signed_part_fn(reader, keep_piece, &taken), 0);
        read_root(reader);
        check_recorded(root_of(reader), FEATURES(DEFAULT_FEATURES));
        check_eq(order_of(root_of(reader)), UAPI16_ORDER_CODEPOINT);
        got = next_object(reader, "a");
        got = uapi16_file_object_free(got);
        got = next_object(reader, "a/file");
        check_eq(uapi16_file_object_inode_token(got, &token), 0);
        check_eq(token, 1);
        got = uapi16_file_object_free(got);
        /* The size of a symbolic link follows from its target, and the
         * hash of no data from the size 0. A reader fills them in, and they
         * are none of the fields of the object. */
        got = next_object(reader, "a/x");
        check_eq(uapi16_file_object_size(got, &number), 0);
        check_eq(number, 4);
        check_stated(got, FEATURES(UAPI16_FEATURE_SYMLINK));
        got = uapi16_file_object_free(got);
        got = next_object(reader, "a-b");
        check_eq(uapi16_file_object_sha256(got, &hash), 0);
        check_hash(&hash, SHA256_OF_NOTHING);
        check_stated(got, FEATURES(UAPI16_FEATURE_SIZE));
        got = uapi16_file_object_free(got);
        got = next_object(reader, "link");
        token = 0;
        check_eq(uapi16_file_object_inode_token(got, &token), 0);
        check_eq(token, 1);
        got = uapi16_file_object_free(got);
        got = next_object(reader, "m");
        got = uapi16_file_object_free(got);
        check_eq(uapi16_reader_next(reader, &got, &e), UAPI16_READ_SIGNATURES_BEGIN);
        /* The callback of the reader has what the writer wrote before the
         * first signature object. */
        check_same(taken.bytes, taken.size, records, signed_size);
        check_eq(uapi16_reader_next_signature(reader, &signature, &e), UAPI16_READ_SIGNATURE);
        check_str(mechanism_of(signature), "openpgp");
        bytes = key_of(signature, &size);
        check_same(bytes, size, "\x01\xab", 2);
        bytes = signature_data_of(signature, &size);
        check_same(bytes, size, data, sizeof(data));
        signature = uapi16_signature_object_free(signature);
        check_eq(uapi16_reader_next_signature(reader, &signature, &e), UAPI16_READ_SIGNATURE);
        check_str(mechanism_of(signature), "pkcs7");
        check(!key_of(signature, &size));
        check(!signature_data_of(signature, &size));
        signature = uapi16_signature_object_free(signature);
        check_eq(uapi16_reader_next_signature(reader, &signature, &e), UAPI16_READ_END);
        reader = uapi16_reader_free(reader);

        /* A writer of records that is freed before it finished leaves no
         * trailer, and a reader takes what it wrote as truncated. */
        check_eq(new_and_begin(unfinished, NULL, NULL, NULL, &w, &e), 0);
        check_eq(uapi16_writer_write_file(w, a, &e), 0);
        w = uapi16_writer_free(w);
        reader = open_reader(unfinished);
        got = next_object(reader, "a");
        got = uapi16_file_object_free(got);
        r = uapi16_reader_next(reader, &got, &e);
        check_refused(r, &e, "noTrailer", NULL, NULL);
        check(!e);
}

/*
 * The field complete of the root says which files of its tree a manifest
 * lists. A writer of records writes it where it is not yes, as the first
 * field of the root, and a reader hands out what it says. A string that the
 * specification does not define reads as no, and null as no field at all.
 * Anything but a string is refused, and so is the field on any other file
 * object, whatever it holds.
 */
static void test_complete(void) {
        static const struct {
                uapi16_complete_t complete;
                const char *record;
        } forms[] = {
                { UAPI16_COMPLETE_YES, ROOT },
                { UAPI16_COMPLETE_NO_DIR,
                  RS "{\"complete\":\"no-dir\",\"mediaType\":\"" UAPI16_MANIFEST_MEDIA_TYPE
                     "\",\"order\":\"codepoint\"}\n" },
                { UAPI16_COMPLETE_NO,
                  RS "{\"complete\":\"no\",\"mediaType\":\"" UAPI16_MANIFEST_MEDIA_TYPE
                     "\",\"order\":\"codepoint\"}\n" },
        };
        static const struct {
                const char *value;
                uapi16_complete_t complete;
        } read[] = {
                { "\"yes\"", UAPI16_COMPLETE_YES },
                { "\"no-dir\"", UAPI16_COMPLETE_NO_DIR },
                { "\"no\"", UAPI16_COMPLETE_NO },
                { "\"later\"", UAPI16_COMPLETE_NO },
                { "\"Yes\"", UAPI16_COMPLETE_NO },
                { "\"\"", UAPI16_COMPLETE_NO },
                { "null", UAPI16_COMPLETE_YES },
        };
        static const char *const not_strings[] = { "true", "0", "[]", "{}" };
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        char record[256];
        int r;

        for (size_t i = 0; i < ELEMENTSOF(forms); i++) {
                _cleanup_(closep) int written = scratch_file();
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *root = make_object("");
                _cleanup_(uapi16_writer_freep) uapi16_writer *w = NULL;
                _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
                _cleanup_(freep) char *text = NULL;
                size_t size;

                check_eq(uapi16_file_object_set_complete(root, forms[i].complete), 0);
                w = begin_records(root, written);
                check_eq(uapi16_writer_finish(w, &e), 0);
                text = read_all(written, &size);
                check_eq(strncmp(text, forms[i].record, strlen(forms[i].record)), 0);
                reader = open_reader(written);
                check_eq(complete_of(root_of(reader)), forms[i].complete);
        }

        for (size_t i = 0; i < ELEMENTSOF(read); i++) {
                _cleanup_(closep) int fd = -1;
                _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;

                check(snprintf(record, sizeof(record),
                               RS "{\"complete\":%s,\"mediaType\":\"" UAPI16_MANIFEST_MEDIA_TYPE "\"}\n" TRAILER,
                               read[i].value) < (int) sizeof(record));
                fd = manifest_file(record);
                reader = open_reader(fd);
                check_eq(complete_of(root_of(reader)), read[i].complete);
        }

        for (size_t i = 0; i < ELEMENTSOF(not_strings); i++) {
                _cleanup_(closep) int fd = -1;
                _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;

                check(snprintf(record, sizeof(record),
                               RS "{\"complete\":%s,\"mediaType\":\"" UAPI16_MANIFEST_MEDIA_TYPE "\"}\n" TRAILER,
                               not_strings[i]) < (int) sizeof(record));
                fd = manifest_file(record);
                check_eq(uapi16_reader_open(fd, &reader, &e), 0);
                r = read_first(reader, &e);
                check_refused(r, &e, "fieldType", "", "complete");
        }

        /* Only the root has the field, whatever it holds. */
        {
                _cleanup_(closep) int fd = manifest_file(ROOT RS "{\"name\":\"x\",\"complete\":\"yes\"}\n" TRAILER);
                _cleanup_(uapi16_reader_freep) uapi16_reader *reader = open_reader(fd);
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *got = NULL;

                r = uapi16_reader_next(reader, &got, &e);
                check_refused(r, &e, "fieldNotPermitted", "x", "complete");
        }
}

/*
 * A manifest whose root declares that it is not complete can leave out the
 * file objects of directories. A reader hands out the file objects below
 * them, and so does one of a manifest that a writer of records wrote with
 * such a root. Both refuse a file object below one that is not a
 * directory, one that comes after file objects below it, and a directory
 * where the root declares UAPI16_COMPLETE_NO_DIR. A complete manifest has
 * the directory of every file object.
 */
static void test_incomplete(void) {
        static const char *const names[] = { "a/b/x", "a/b/y", "a/c", "d/e/f" };
        static const struct {
                const char *text, *problem, *path, *field;
        } refused[] = {
                { RS "{\"complete\":\"no\",\"mediaType\":\"" UAPI16_MANIFEST_MEDIA_TYPE "\"}\n"
                  RS "{\"name\":\"a\"}\n" RS "{\"name\":\"a/b/x\"}\n" TRAILER,
                  "misplaced", "a/b/x", NULL },
                { RS "{\"complete\":\"no\",\"mediaType\":\"" UAPI16_MANIFEST_MEDIA_TYPE "\"}\n"
                  RS "{\"name\":\"a/x\"}\n" RS "{\"name\":\"a\",\"type\":\"dir\"}\n" TRAILER,
                  "misplaced", "a", NULL },
                { RS "{\"complete\":\"no-dir\",\"mediaType\":\"" UAPI16_MANIFEST_MEDIA_TYPE "\"}\n"
                  RS "{\"name\":\"a\",\"type\":\"dir\"}\n" TRAILER,
                  "directoryNotPermitted", "a", "type" },
                { RS "{\"complete\":\"yes\",\"mediaType\":\"" UAPI16_MANIFEST_MEDIA_TYPE "\"}\n"
                  RS "{\"name\":\"a/x\"}\n" TRAILER,
                  "misplaced", "a/x", NULL },
        };
        static const uapi16_complete_t incomplete[] = { UAPI16_COMPLETE_NO_DIR, UAPI16_COMPLETE_NO };
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        int r;

        for (size_t i = 0; i < ELEMENTSOF(incomplete); i++) {
                _cleanup_(closep) int written = scratch_file();
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *root = make_object("");
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *got = NULL;
                _cleanup_(uapi16_writer_freep) uapi16_writer *w = NULL;
                _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;

                /* A writer of records writes the file objects below the
                 * directories it is not given, and refuses what a reader
                 * refuses. */
                check_eq(uapi16_file_object_set_complete(root, incomplete[i]), 0);
                w = begin_records(root, written);
                for (size_t j = 0; j < ELEMENTSOF(names); j++) {
                        _cleanup_(uapi16_file_object_freep) uapi16_file_object *file = make_object(names[j]);

                        check_eq(uapi16_writer_write_file(w, file, &e), 0);
                }
                {
                        _cleanup_(uapi16_file_object_freep) uapi16_file_object *below = make_object("d/e/f/g");
                        _cleanup_(uapi16_file_object_freep) uapi16_file_object *late = make_object("d");
                        _cleanup_(uapi16_file_object_freep) uapi16_file_object *dir = make_object("z");
                        size_t before = size_of(written);

                        r = uapi16_writer_write_file(w, below, &e);
                        check_refused(r, &e, "misplaced", "d/e/f/g", NULL);
                        r = uapi16_writer_write_file(w, late, &e);
                        check_refused(r, &e, "misplaced", "d", NULL);
                        check_eq(uapi16_file_object_set_type(dir, S_IFDIR), 0);
                        r = uapi16_writer_write_file(w, dir, &e);
                        if (incomplete[i] == UAPI16_COMPLETE_NO_DIR) {
                                check_refused(r, &e, "directoryNotPermitted", "z", "type");
                                check_eq(size_of(written), before);
                        } else
                                check_eq(r, 0);
                }
                check_eq(uapi16_writer_finish(w, &e), 0);

                /* A reader hands them out as they were written. */
                reader = open_reader(written);
                check_eq(complete_of(root_of(reader)), incomplete[i]);
                for (size_t j = 0; j < ELEMENTSOF(names); j++) {
                        check_eq(uapi16_reader_next(reader, &got, &e), UAPI16_READ_FILE);
                        check_str(name_of(got), names[j]);
                }
                if (incomplete[i] == UAPI16_COMPLETE_NO) {
                        check_eq(uapi16_reader_next(reader, &got, &e), UAPI16_READ_FILE);
                        check_str(name_of(got), "z");
                        check_eq(type_of(got), S_IFDIR);
                }
                check_eq(uapi16_reader_next(reader, &got, &e), UAPI16_READ_END);
                check(!e);
        }

        for (size_t i = 0; i < ELEMENTSOF(refused); i++) {
                _cleanup_(closep) int fd = manifest_file(refused[i].text);
                _cleanup_(uapi16_reader_freep) uapi16_reader *reader = open_reader(fd);
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *got = NULL;

                do
                        r = uapi16_reader_next(reader, &got, &e);
                while (r == UAPI16_READ_FILE);
                check_refused(r, &e, refused[i].problem, refused[i].path, refused[i].field);
        }
}

/*
 * A manifest writer lists the files that its options say, and declares
 * that, whatever a root that is added declares. With UAPI16_COMPLETE_NO it
 * leaves out a directory that nothing added instead of making it up. With
 * UAPI16_COMPLETE_NO_DIR the walk adds no directory, and a directory of the
 * caller is refused when it is added. A reader reads back what the options
 * said.
 */
static void test_incomplete_trees(void) {
        static const char *const yes_names[] = { "a", "a/file", "a/linked-too", "b", "b/c", "fifo", "link", "linked" };
        static const char *const no_names[] = { "a", "a/file", "a/linked-too", "b/c", "fifo", "link", "linked" };
        static const char *const no_dir_names[] = { "a/file", "a/linked-too", "b/c", "fifo", "link", "linked" };
        static const uapi16_complete_t declared[] = { UAPI16_COMPLETE_YES, UAPI16_COMPLETE_NO, UAPI16_COMPLETE_NO_DIR };
        static const struct {
                uapi16_complete_t complete;
                const char *const *names;
                size_t n_names;
                uint64_t directories;
        } cases[] = {
                { UAPI16_COMPLETE_YES, yes_names, ELEMENTSOF(yes_names), 3 },
                { UAPI16_COMPLETE_NO, no_names, ELEMENTSOF(no_names), 2 },
                { UAPI16_COMPLETE_NO_DIR, no_dir_names, ELEMENTSOF(no_dir_names), 1 },
        };
        _cleanup_(closep) int tree = make_tree("incomplete-trees");
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *given = make_object("b/c");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *dir = make_object("x");
        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *without = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        int r;

        check_eq(uapi16_file_object_set_size(given, 0), 0);
        check_eq(uapi16_file_object_set_type(dir, S_IFDIR), 0);

        for (size_t i = 0; i < ELEMENTSOF(cases); i++)
                for (size_t j = 0; j < ELEMENTSOF(declared); j++) {
                        _cleanup_(closep) int written = scratch_file();
                        _cleanup_(uapi16_file_object_freep) uapi16_file_object *root = make_object("");
                        _cleanup_(uapi16_file_object_freep) uapi16_file_object *got = NULL;
                        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *w = NULL;
                        _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *report = NULL;
                        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;

                        check_eq(uapi16_manifest_options_set_complete(o, cases[i].complete), 0);
                        check_eq(uapi16_file_object_set_complete(root, declared[j]), 0);
                        check_eq(uapi16_manifest_writer_open(o, written, &w, &e), 0);
                        check_eq(uapi16_manifest_writer_add_object(w, root, &e), 0);
                        check_eq(uapi16_manifest_writer_add_object(w, given, &e), 0);
                        check_eq(uapi16_manifest_writer_add_tree(w, tree, UAPI16_ADD_NONE, &e), 0);
                        check_eq(uapi16_manifest_writer_finish(w, &report, &e), 0);
                        check_eq(files_of(report), 4);
                        check_eq(directories_of(report), cases[i].directories);
                        check_eq(others_of(report), 2);

                        reader = open_reader(written);
                        check_eq(complete_of(root_of(reader)), cases[i].complete);
                        for (size_t k = 0; k < cases[i].n_names; k++) {
                                check_eq(uapi16_reader_next(reader, &got, &e), UAPI16_READ_FILE);
                                check_str(name_of(got), cases[i].names[k]);
                        }
                        check_eq(uapi16_reader_next(reader, &got, &e), UAPI16_READ_END);
                        check(!e);
                }

        /* A directory of the caller, where the options list none. */
        check_eq(uapi16_manifest_options_set_complete(o, UAPI16_COMPLETE_NO_DIR), 0);
        without = open_writer(o);
        r = uapi16_manifest_writer_add_object(without, dir, &e);
        check_refused(r, &e, "directoryNotPermitted", "x", "type");
        check_eq(uapi16_manifest_writer_finish(without, NULL, &e), 0);
}

/*
 * The manifest of `tree` for the options `o`, walked with `flags`, with a
 * root that declares `declared` added before the walk. Returns what the
 * first call that fails returns, with its error in `e`.
 */
static int write_declared(const uapi16_manifest_options *o, int fd, int tree, uapi16_complete_t declared,
                          uapi16_add_flags_t flags, uapi16_manifest_report **ret_report, uapi16_error **e) {
        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *w = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *root = make_object("");
        int r;

        check_eq(uapi16_file_object_set_complete(root, declared), 0);
        r = uapi16_manifest_writer_open(o, fd, &w, e);
        if (r >= 0)
                r = uapi16_manifest_writer_add_object(w, root, e);
        if (r >= 0)
                r = uapi16_manifest_writer_add_tree(w, tree, flags, e);
        if (r >= 0)
                r = uapi16_manifest_writer_finish(w, ret_report, e);
        return r;
}

/*
 * Options that declare UAPI16_COMPLETE_NO_DIR have the walk read nothing of
 * a directory but its status and its entries, as the manifest writes
 * nothing of one. A directory with an extended attribute whose name a
 * manifest can't hold goes through then, with the file in it, where any
 * other options fail the walk at it, and UAPI16_ADD_GRACEFUL leaves it out
 * with everything in it, also with a root that declares
 * UAPI16_COMPLETE_NO_DIR. It is skipped where the temporary directory takes
 * no such name.
 */
static void test_unread_directories(void) {
        static const struct {
                uapi16_complete_t complete;
                uapi16_complete_t declared;
        } others[] = {
                { UAPI16_COMPLETE_YES, UAPI16_COMPLETE_YES },
                { UAPI16_COMPLETE_NO, UAPI16_COMPLETE_NO },
                { UAPI16_COMPLETE_YES, UAPI16_COMPLETE_NO_DIR },
        };
        _cleanup_(closep) int tree = make_dir(tmp_fd, "unread-directories"), odd = -1;
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        int r;

        odd = make_dir(tree, "odd");
        make_file(odd, "file", "data");
        make_file(tree, "plain", "");
        if (fsetxattr(odd, "user.\xff", "", 0, 0) < 0) {
                fprintf(stderr, "skipping an attribute name a manifest can't hold on a directory: %m\n");
                return;
        }
        check_eq(set_features(o, FEATURES(DEFAULT_FEATURES, UAPI16_FEATURE_USER_XATTR)), 0);

        for (size_t i = 0; i < ELEMENTSOF(others); i++) {
                _cleanup_(closep) int fd = scratch_file();
                _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *report = NULL;
                _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *plain = NULL;

                check_eq(uapi16_manifest_options_set_complete(o, others[i].complete), 0);
                r = write_declared(o, fd, tree, others[i].declared, UAPI16_ADD_NONE, NULL, &e);
                check_error(r, e, UAPI16_ERROR_FEATURE_UNAVAILABLE, EOPNOTSUPP, "odd", CHECK_FEATURE);
                check_eq(uapi16_error_feature(e), UAPI16_FEATURE_USER_XATTR);
                e = uapi16_error_free(e);
                empty(fd);
                check_eq(write_declared(o, fd, tree, others[i].declared, UAPI16_ADD_GRACEFUL, &report, &e), 0);
                check_eq(entries_omitted_of(report), 1);
                check_eq(files_of(report), 1);
                reader = open_reader(fd);
                plain = next_object(reader, "plain");
                check_ends(reader);
        }

        check_eq(uapi16_manifest_options_set_complete(o, UAPI16_COMPLETE_NO_DIR), 0);
        for (int graceful = 0; graceful < 2; graceful++) {
                _cleanup_(closep) int fd = scratch_file();
                _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *report = NULL;
                _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *file = NULL, *plain = NULL;
                uapi16_add_flags_t flags = graceful ? UAPI16_ADD_GRACEFUL : UAPI16_ADD_NONE;

                check_eq(write_declared(o, fd, tree, UAPI16_COMPLETE_YES, flags, &report, &e), 0);
                check_eq(entries_omitted_of(report), 0);
                check_eq(fields_omitted_of(report), 0);
                check_eq(files_of(report), 2);
                check_eq(directories_of(report), 1);
                reader = open_reader(fd);
                file = next_object(reader, "odd/file");
                plain = next_object(reader, "plain");
                check_ends(reader);
        }
        check(!e);
}

/*
 * The fields of the features that say something of a file by not being
 * there: whether it is read-only, its extended attributes, its inode flags
 * and its DOS attributes. A writer of records writes them, and what a
 * reader hands out has them, also where the record left them out because
 * the features of the manifest say them.
 */
static void test_record_fields(void) {
        _cleanup_(closep) int written = scratch_file();
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *root = make_root(FEATURES_OF_TREES);
        _cleanup_(uapi16_writer_freep) uapi16_writer *w = NULL;
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *d = make_object("d");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *f = make_hello("d/f");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *plain = make_object("plain");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *got = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        static const char binary[] = { 0, (char) 0xfe, 'x' };
        uapi16_sha256_digest_t hash;
        uint32_t mode = 0;
        uapi16_flags_t flags = FLAGS(77, 77);
        features_t features;
        uint64_t size = 0;
        size_t count = 77, value_size = 77;
        const char *name = NULL;
        const void *value = NULL;

        /* A directory that is not read-only, with extended attributes, an
         * inode flag that is set and one that is not, and DOS attributes
         * the same way. */
        check_eq(uapi16_file_object_set_type(d, S_IFDIR), 0);
        check_eq(uapi16_file_object_set_mode(d, 0755), 0);
        check_eq(uapi16_file_object_set_read_only(d, UAPI16_READ_ONLY_NO), 0);
        check_eq(uapi16_file_object_add_user_xattr(d, "text", "a value", 7), 0);
        check_eq(uapi16_file_object_add_user_xattr(d, "binary", binary, sizeof(binary)), 0);
        check_eq(uapi16_file_object_add_user_xattr(d, "empty", NULL, 0), 0);
        check_eq(uapi16_file_object_set_inode_flags(d, FLAGS(NODUMP_FL | APPEND_FL, NODUMP_FL)), 0);
        check_eq(uapi16_file_object_set_dos_attributes(d, FLAGS(DOS_HIDDEN | DOS_ARCHIVE, DOS_HIDDEN)), 0);

        /* A regular file that is read-only and lists no extended
         * attributes. */
        check_eq(uapi16_file_object_set_mode(f, 0444), 0);
        check_eq(uapi16_file_object_set_read_only(f, UAPI16_READ_ONLY_YES), 0);
        check_eq(uapi16_file_object_set_user_xattrs(f, no_xattrs, 0), 0);

        w = begin_records(root, written);
        check_eq(uapi16_writer_write_file(w, d, &e), 0);
        check_eq(uapi16_writer_write_file(w, f, &e), 0);
        check_eq(uapi16_writer_write_file(w, plain, &e), 0);
        check_eq(uapi16_writer_finish(w, &e), 0);
        w = uapi16_writer_free(w);

        reader = open_reader(written);
        check_recorded(root_of(reader), FEATURES_OF_TREES);
        /* The root said nothing. The manifest says by its features that
         * it is not read-only, has no extended attributes and none of the
         * flags, which is none of its fields. */
        check_eq(read_only_of(root_of(reader)), UAPI16_READ_ONLY_NO);
        check_eq(uapi16_file_object_user_xattrs(root_of(reader), &count), 0);
        check_eq(count, 0);
        check_eq(uapi16_file_object_inode_flags(root_of(reader), &flags), 0);
        check_eq(flags.stated, INODE_FLAGS);
        check_eq(flags.set, 0);
        check_stated(root_of(reader), features_none());

        got = next_object(reader, "d");
        check_eq(read_only_of(got), UAPI16_READ_ONLY_NO);
        check_eq(uapi16_file_object_user_xattrs(got, &count), 0);
        check_eq(count, 3);
        check_eq(user_xattr_of(got, 0, &name, &value, &value_size), 0);
        check_str(name, "binary");
        check_same(value, value_size, binary, sizeof(binary));
        check_eq(user_xattr_of(got, 1, &name, &value, &value_size), 0);
        check_str(name, "empty");
        check_eq(value_size, 0);
        check_eq(user_xattr_of(got, 2, &name, &value, &value_size), 0);
        check_str(name, "text");
        check_same(value, value_size, "a value", 7);
        check_eq(uapi16_file_object_inode_flags(got, &flags), 0);
        check_eq(flags.stated, INODE_FLAGS);
        check_eq(flags.set, NODUMP_FL);
        check_eq(uapi16_file_object_dos_attributes(got, &flags), 0);
        check_eq(flags.stated, DOS_ATTRIBUTES);
        check_eq(flags.set, DOS_HIDDEN);
        /* Of these it has the fields that its record has: the flags that
         * are set, and the extended attributes. */
        features = FEATURES(UAPI16_FEATURE_MODE, UAPI16_FEATURE_USER_XATTR,
                            UAPI16_FEATURE_FLAG_NO_DUMP, UAPI16_FEATURE_FLAG_HIDDEN);
        check_stated(got, features);
        got = uapi16_file_object_free(got);

        got = next_object(reader, "d/f");
        check_eq(uapi16_file_object_mode(got, &mode), 0);
        check_eq(mode, 0444);
        check_eq(read_only_of(got), UAPI16_READ_ONLY_YES);
        check_eq(uapi16_file_object_user_xattrs(got, &count), 0);
        check_eq(count, 0);
        check_eq(uapi16_file_object_inode_flags(got, &flags), 0);
        check_eq(flags.stated, INODE_FLAGS);
        check_eq(flags.set, 0);
        check_eq(uapi16_file_object_dos_attributes(got, &flags), 0);
        check_eq(flags.stated, DOS_ATTRIBUTES);
        check_eq(flags.set, 0);
        check_eq(uapi16_file_object_size(got, &size), 0);
        check_eq(size, 5);
        check_eq(uapi16_file_object_sha256(got, &hash), 0);
        check_hash(&hash, SHA256_OF_HELLO);
        features = FEATURES(UAPI16_FEATURE_MODE, UAPI16_FEATURE_SIZE, UAPI16_FEATURE_SHA256,
                            UAPI16_FEATURE_READ_ONLY);
        check_stated(got, features);
        got = uapi16_file_object_free(got);

        /* The file that said nothing has what the features say, and no
         * field of them. */
        got = next_object(reader, "plain");
        check_eq(read_only_of(got), UAPI16_READ_ONLY_NO);
        check_eq(uapi16_file_object_user_xattrs(got, &count), 0);
        check_eq(count, 0);
        check_eq(uapi16_file_object_inode_flags(got, &flags), 0);
        check_eq(flags.stated, INODE_FLAGS);
        check_eq(flags.set, 0);
        check_eq(uapi16_file_object_dos_attributes(got, &flags), 0);
        check_eq(flags.stated, DOS_ATTRIBUTES);
        check_eq(flags.set, 0);
        check_stated(got, features_none());
        check_ends(reader);
        check(!e);
}

/*
 * What a reader hands out, a writer of records writes back: the root and
 * every file object of the manifest of a tree, to the same bytes. What the
 * reader filled in for the features of the manifest is left out again.
 */
static void test_copies(void) {
        const features_t features = FEATURES(DEFAULT_FEATURES, UAPI16_FEATURE_MTIME,
                                                  UAPI16_FEATURE_READ_ONLY,
                                                  UAPI16_FEATURE_USER_NAME,
                                                  UAPI16_FEATURE_GROUP_NAME);
        _cleanup_(closep) int tree = make_tree("copies"), original = scratch_file(), copy = scratch_file();
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_writer_freep) uapi16_writer *w = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        _cleanup_(freep) char *generated = NULL, *copied = NULL;
        size_t generated_size, copied_size, files = 0;
        bool read_only = false;

        /* A tree with a file that is read-only, which its record says, and
         * files that are not, which the features say. */
        check_eq(fchmodat(tree, "a/file", 0444, 0), 0);
        check_eq(set_features(o, features), 0);
        check_eq(write_manifest(o, original, tree, UAPI16_ADD_NONE, NULL, &e), 0);

        /* The root of the reader begins the copy with what the manifest
         * records and its order. */
        reader = open_reader(original);
        check_recorded(root_of(reader), features);
        check_eq(new_and_begin(copy, root_of(reader), NULL, NULL, &w, &e), 0);
        for (;;) {
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *file = NULL;
                int r = uapi16_reader_next(reader, &file, &e);

                if (r == UAPI16_READ_END)
                        break;
                check_eq(r, UAPI16_READ_FILE);
                if (strcmp(name_of(file), "a/file") == 0) {
                        check_eq(read_only_of(file), UAPI16_READ_ONLY_YES);
                        check(states(file, UAPI16_FEATURE_READ_ONLY));
                        read_only = true;
                } else {
                        check_eq(read_only_of(file), UAPI16_READ_ONLY_NO);
                        check(!states(file, UAPI16_FEATURE_READ_ONLY));
                }
                check_eq(uapi16_writer_write_file(w, file, &e), 0);
                files++;
        }
        check_eq(uapi16_writer_finish(w, &e), 0);
        check_eq(files, 6);
        check(read_only);
        reader = uapi16_reader_free(reader);
        w = uapi16_writer_free(w);

        generated = read_all(original, &generated_size);
        copied = read_all(copy, &copied_size);
        check_manifest(generated, generated_size);
        check(strstr(generated, "\"readOnly\":true"));
        check(!strstr(generated, "\"readOnly\":false"));
        check_same(copied, copied_size, generated, generated_size);
        check(!e);
}

/*
 * A manifest that declares no order. A root takes UAPI16_ORDER_NONE, and a
 * writer of records that begins with it writes the file objects in the
 * order of the caller and checks what it can without an order: that each
 * comes right after the object of its directory, and that no name comes
 * again right after the entries of the directory it names. A name that
 * comes again later is not found. A new root declares the code point
 * order, and so does no root. A writer that sorts declares it whatever its
 * root declares.
 */
static void test_no_order(void) {
        /* File objects as a caller that does not sort has them, and the
         * rule a writer of records refuses each for: without an order, and
         * with the code point order. */
        static const struct {
                const char *name;
                uint32_t type;
                const char *unordered, *ordered;
        } steps[] = {
                { "b", S_IFDIR, NULL, NULL },
                { "b/z", S_IFREG, NULL, NULL },
                /* After b/z, which it sorts before. */
                { "b/y", S_IFREG, NULL, "outOfOrder" },
                /* A name that comes twice, with another one in between. */
                { "b/z", S_IFREG, NULL, "duplicateName" },
                /* The directory again, right after its entries. */
                { "b", S_IFDIR, "duplicateName", "duplicateName" },
                { "a", S_IFREG, NULL, "outOfOrder" },
                /* The same name again, right away. */
                { "a", S_IFREG, "duplicateName", "outOfOrder" },
                /* Not right after the object of its directory. */
                { "b/x", S_IFREG, "misplaced", "outOfOrder" },
        };
        static const char *const unordered_names[] = { "b", "b/z", "b/y", "b/z", "a" };
        static const char *const ordered_names[] = { "b", "b/z" };
        _cleanup_(closep) int tree = make_tree("no-order"), out = make_dir(tmp_fd, "no-order-out");
        _cleanup_(closep) int unsorted = scratch_file(), copy = scratch_file(), listed = -1;
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_writer_freep) uapi16_writer *w = NULL;
        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *listing = NULL;
        _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *report = NULL;
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *root = make_object(""), *got = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        _cleanup_(freep) char *text = NULL, *copied = NULL;
        size_t text_size, copied_size;
        int r;

        /* A new root declares the code point order, which it takes away. */
        check_eq(order_of(root), UAPI16_ORDER_CODEPOINT);
        check_eq(uapi16_file_object_set_order(root, UAPI16_ORDER_NONE), 0);
        check_eq(order_of(root), UAPI16_ORDER_NONE);

        /* A writer of records that begins with it writes the file objects
         * as they come. It lets the name through that comes twice with
         * another one in between, and refuses the three it can tell without
         * an order. What it refuses is not written. */
        check_eq(new_and_begin(unsorted, root, NULL, NULL, &w, &e), 0);
        check(w && !e);
        for (size_t i = 0; i < ELEMENTSOF(steps); i++) {
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *file = make_object(steps[i].name);
                size_t before = size_of(unsorted);

                check_eq(uapi16_file_object_set_type(file, steps[i].type), 0);
                r = uapi16_writer_write_file(w, file, &e);
                if (steps[i].unordered) {
                        check_refused(r, &e, steps[i].unordered, steps[i].name, NULL);
                        check_eq(size_of(unsorted), before);
                } else {
                        check_eq(r, 0);
                        check(size_of(unsorted) > before);
                }
        }
        check_eq(uapi16_writer_finish(w, &e), 0);
        w = uapi16_writer_free(w);

        /* The manifest declares no order: the root a reader hands out has
         * none, which a caller that relies on the code point order finds
         * there. The reader takes the file objects in the order they are
         * in, and its root begins a copy of the same bytes. */
        text = read_all(unsorted, &text_size);
        check_manifest(text, text_size);
        check(!strstr(text, "\"order\""));
        reader = open_reader(unsorted);
        check_eq(order_of(root_of(reader)), UAPI16_ORDER_NONE);
        check_eq(new_and_begin(copy, root_of(reader), NULL, NULL, &w, &e), 0);
        for (size_t i = 0; i < ELEMENTSOF(unordered_names); i++) {
                check_eq(uapi16_reader_next(reader, &got, &e), UAPI16_READ_FILE);
                check_str(name_of(got), unordered_names[i]);
                check_eq(uapi16_writer_write_file(w, got, &e), 0);
        }
        check_eq(uapi16_reader_next(reader, &got, &e), UAPI16_READ_END);
        reader = uapi16_reader_free(reader);
        check_eq(uapi16_writer_finish(w, &e), 0);
        w = uapi16_writer_free(w);
        copied = read_all(copy, &copied_size);
        check_same(copied, copied_size, text, text_size);

        /* A writer that sorts takes the root without an order, and declares
         * the code point order all the same, for a walk as well. */
        check_eq(uapi16_manifest_writer_create_at(o, out, "m", &listing, &e), 0);
        check_eq(uapi16_manifest_writer_add_object(listing, root, &e), 0);
        check_eq(uapi16_manifest_writer_add_tree(listing, tree, UAPI16_ADD_NONE, &e), 0);
        check_eq(uapi16_manifest_writer_finish(listing, &report, &e), 0);
        listing = uapi16_manifest_writer_free(listing);
        check_eq(files_of(report), 3);
        listed = openat(out, "m", O_RDONLY | O_CLOEXEC);
        check(listed >= 0);
        reader = open_reader(listed);
        check_eq(order_of(root_of(reader)), UAPI16_ORDER_CODEPOINT);
        reader = uapi16_reader_free(reader);

        /* With the code point order of a new root, of no root, and of the
         * root that has it set again, the names have to be in it, and every
         * name that comes twice is found. */
        for (int i = 0; i < 3; i++) {
                _cleanup_(closep) int sorted = scratch_file();
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *new_root = make_object("");
                const uapi16_file_object *given = i == 0 ? new_root : i == 1 ? NULL : root;

                if (i == 2)
                        check_eq(uapi16_file_object_set_order(root, UAPI16_ORDER_CODEPOINT), 0);
                check_eq(new_and_begin(sorted, given, NULL, NULL, &w, &e), 0);
                for (size_t j = 0; j < ELEMENTSOF(steps); j++) {
                        _cleanup_(uapi16_file_object_freep) uapi16_file_object *file = make_object(steps[j].name);
                        size_t before = size_of(sorted);

                        check_eq(uapi16_file_object_set_type(file, steps[j].type), 0);
                        r = uapi16_writer_write_file(w, file, &e);
                        if (steps[j].ordered) {
                                check_refused(r, &e, steps[j].ordered, steps[j].name, NULL);
                                check_eq(size_of(sorted), before);
                        } else {
                                check_eq(r, 0);
                                check(size_of(sorted) > before);
                        }
                }
                check_eq(uapi16_writer_finish(w, &e), 0);
                w = uapi16_writer_free(w);
                reader = open_reader(sorted);
                check_eq(order_of(root_of(reader)), UAPI16_ORDER_CODEPOINT);
                for (size_t j = 0; j < ELEMENTSOF(ordered_names); j++) {
                        check_eq(uapi16_reader_next(reader, &got, &e), UAPI16_READ_FILE);
                        check_str(name_of(got), ordered_names[j]);
                }
                check_eq(uapi16_reader_next(reader, &got, &e), UAPI16_READ_END);
                reader = uapi16_reader_free(reader);
        }
        check(!e);
}

/* A manifest with a file object and two signature objects, and how many
 * bytes of it the signature objects sign: all before the first of them. */
#define SIGNED_PART ROOT FILE_OBJECT("a")
#define SIGNED SIGNED_PART SIGNATURE_OBJECT("openpgp") SIGNATURE_OBJECT("pkcs7") TRAILER

/* A manifest with a file object after a signature object, which is in
 * record 3: the root is in record 0. */
#define FILE_AFTER_SIGNATURE ROOT FILE_OBJECT("a") SIGNATURE_OBJECT("openpgp") FILE_OBJECT("b") TRAILER
#define RECORD_AFTER_SIGNATURE 3

/* What a reader says of such a file object, of a manifest that ends
 * without its trailer, and of "a" after "b" in record 2 of a manifest that
 * declares the code point order. */
#define SAID_FILE_AFTER_SIGNATURE "a file object follows a signature object"
#define SAID_NO_TRAILER "manifest lacks the trailer object, it is truncated"
#define SAID_OUT_OF_ORDER "comes after 'b', which it sorts before in the code point ordering"

/* What a reader fails with that a manifest breaks the rule `problem` for:
 * an error of the kind UAPI16_ERROR_MANIFEST that names the rule. */
static void check_broken(int r, uapi16_error **e, const char *problem) {
        check_eq(r, -EBADMSG);
        check(*e);
        check_eq(uapi16_error_kind(*e), UAPI16_ERROR_MANIFEST);
        check_eq(uapi16_error_errno(*e), EBADMSG);
        check_str(problem_name(*e), problem);
        *e = uapi16_error_free(*e);
}

/*
 * A key that is none of the keys the specification defines for its object,
 * but equals one when ASCII letters are compared without regard to case,
 * such as "Size" for "size", is refused, and the error names that field: in
 * a file object, in a contents object and in a signature object, and for
 * "mediaType" whatever the object is. The last manifest has the key in its
 * trailer, so it needs no other. Where the specification defines no such
 * key, a key in another case is taken: "Size" in a signature object, which
 * has no field "size", and "Text" as the name of an extended attribute.
 */
static void test_case_variants(void) {
        static const struct {
                const char *text, *path, *field;
                uint64_t record;
                const char *message;
        } refused[] = {
                { ROOT RS "{\"name\":\"a\",\"size\":5,\"Size\":7}\n" TRAILER, "a", "size", 1,
                  "manifest record 1 (a): key 'Size' only differs from 'size' by case" },
                { ROOT RS "{\"name\":\"a\",\"\\u0053iZe\":5}\n" TRAILER, "a", "size", 1,
                  "manifest record 1 (a): key 'SiZe' only differs from 'size' by case" },
                { ROOT RS "{\"contents\":[{\"File\":\"b\"}],\"name\":\"a\"}\n" TRAILER, "a", "file", 1,
                  "manifest record 1 (a): key 'File' only differs from 'file' by case" },
                { ROOT RS "{\"Mechanism\":\"pkcs7\",\"mediaType\":\"" UAPI16_SIGNATURE_MEDIA_TYPE "\"}\n" TRAILER,
                  NULL, "mechanism", 1, "manifest record 1: key 'Mechanism' only differs from 'mechanism' by case" },
                { ROOT RS "{\"MediaType\":\"x\",\"mediaType\":\"" UAPI16_TRAILER_MEDIA_TYPE "\"}\n", NULL,
                  "mediaType", 1, "manifest record 1: key 'MediaType' only differs from 'mediaType' by case" },
        };
        static const char taken[] = RS "{\"features\":[\"user-xattr\"],\"mediaType\":\"" UAPI16_MANIFEST_MEDIA_TYPE "\"}\n"
                RS "{\"extendedAttributes\":{\"user\":{\"Text\":{\"text\":\"c\"}}},\"name\":\"a\"}\n"
                RS "{\"Size\":1,\"mechanism\":\"pkcs7\",\"mediaType\":\"" UAPI16_SIGNATURE_MEDIA_TYPE "\"}\n" TRAILER;
        _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *signature = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *file = NULL;
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        uapi16_xattr_t xattr;
        int r;

        for (size_t i = 0; i < ELEMENTSOF(refused); i++) {
                check_eq(uapi16_reader_open_memory(refused[i].text, strlen(refused[i].text), &reader, NULL), 0);
                while ((r = uapi16_reader_next(reader, &file, &e)) == UAPI16_READ_ROOT || r == UAPI16_READ_FILE)
                        ;
                if (r == UAPI16_READ_SIGNATURES_BEGIN)
                        while ((r = uapi16_reader_next_signature(reader, &signature, &e)) == UAPI16_READ_SIGNATURE)
                                ;
                check_eq(uapi16_error_manifest_problem(e), UAPI16_MANIFEST_PROBLEM_FIELD_CASE);
                check_str(uapi16_error_message(e), refused[i].message);
                check_record(e, refused[i].record);
                check_refused(r, &e, "fieldCase", refused[i].path, refused[i].field);
                reader = uapi16_reader_free(reader);
        }

        check_eq(uapi16_reader_open_memory(taken, strlen(taken), &reader, NULL), 0);
        read_root(reader);
        check_eq(uapi16_reader_next(reader, &file, NULL), UAPI16_READ_FILE);
        check_eq(uapi16_file_object_user_xattr(file, 0, &xattr), 0);
        check_str(xattr.name, "Text");
        check_eq(uapi16_reader_next(reader, &file, NULL), UAPI16_READ_SIGNATURES_BEGIN);
        check_eq(uapi16_reader_next_signature(reader, &signature, NULL), UAPI16_READ_SIGNATURE);
        check_eq(uapi16_reader_next_signature(reader, &signature, NULL), UAPI16_READ_END);
}

/*
 * A key that is not printable ASCII is refused in an object that the
 * specification defines keys for: in the object of a record whatever the
 * record holds, a trailer too, and in a contents object, where the error
 * names the field "contents". The last two manifests have the key in their
 * trailer, so they need no other. Where keys are data it is taken: as the
 * name of an extended attribute beyond ASCII, and beyond ASCII or with a
 * control character in the value of an extension field.
 */
static void test_unprintable_keys(void) {
        static const struct {
                const char *text, *path, *field, *message;
        } refused[] = {
                { ROOT RS "{\"name\":\"a\",\"\\u017fize\":5}\n" TRAILER, NULL, NULL,
                  "manifest record 1: key '\xc5\xbfize' is not printable ASCII" },
                { ROOT RS "{\"name\":\"a\",\"\\u0001\":5}\n" TRAILER, NULL, NULL,
                  "manifest record 1: key '\\u{1}' is not printable ASCII" },
                { ROOT RS "{\"contents\":[{\"f\xc3\xafle\":\"b\"}],\"name\":\"a\"}\n" TRAILER, "a", "contents",
                  "manifest record 1 (a): key 'f\xc3\xafle' is not printable ASCII" },
                { ROOT RS "{\"contents\":[{\"file\":\"b\",\"\\u001f\":1}],\"name\":\"a\"}\n" TRAILER, "a", "contents",
                  "manifest record 1 (a): key '\\u{1f}' is not printable ASCII" },
                { ROOT RS "{\"mediaType\":\"" UAPI16_TRAILER_MEDIA_TYPE "\",\"\xc3\xa9\":1}\n", NULL, NULL,
                  "manifest record 1: key '\xc3\xa9' is not printable ASCII" },
                { ROOT RS "{\"mediaType\":\"" UAPI16_TRAILER_MEDIA_TYPE "\",\"\x7f\":1}\n", NULL, NULL,
                  "manifest record 1: key '\\u{7f}' is not printable ASCII" },
        };
        static const char taken[] = RS "{\"features\":[\"user-xattr\"],\"mediaType\":\"" UAPI16_MANIFEST_MEDIA_TYPE "\"}\n"
                RS "{\"extendedAttributes\":{\"user\":{\"\xc3\xa9\":{\"text\":\"c\"}}},\"name\":\"a\","
                "\"xA\":{\"\xc5\xbfize\":7,\"\\u0001\\u001f\x7f\":8}}\n" TRAILER;
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *file = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        uapi16_xattr_t xattr;
        const char *value = NULL;
        int r;

        for (size_t i = 0; i < ELEMENTSOF(refused); i++) {
                check_eq(uapi16_reader_open_memory(refused[i].text, strlen(refused[i].text), &reader, NULL), 0);
                while ((r = uapi16_reader_next(reader, &file, &e)) == UAPI16_READ_ROOT || r == UAPI16_READ_FILE)
                        ;
                check_eq(uapi16_error_manifest_problem(e), UAPI16_MANIFEST_PROBLEM_KEY_NOT_PRINTABLE);
                check_str(uapi16_error_message(e), refused[i].message);
                check_record(e, 1);
                check_refused(r, &e, "keyNotPrintable", refused[i].path, refused[i].field);
                reader = uapi16_reader_free(reader);
        }

        check_eq(uapi16_reader_open_memory(taken, strlen(taken), &reader, NULL), 0);
        read_root(reader);
        check_eq(uapi16_reader_next(reader, &file, NULL), UAPI16_READ_FILE);
        check_eq(uapi16_file_object_user_xattr(file, 0, &xattr), 0);
        check_str(xattr.name, "\xc3\xa9");
        check_eq(uapi16_file_object_extension_value(file, "xA", &value), 0);
        check_str(value, "{\"\xc5\xbfize\":7,\"\\u0001\\u001f\x7f\":8}");
        check_eq(uapi16_reader_next(reader, &file, NULL), UAPI16_READ_END);
}

/*
 * The read flow: the root and the file objects come from
 * uapi16_reader_next(), which says where they end, with signature objects to
 * follow or with the trailer. The signature objects come from
 * uapi16_reader_next_signature(), or are passed over by
 * uapi16_reader_next(). A reader that failed to read an object takes
 * nothing more.
 */
static void test_reading(void) {
        static const int no_descriptors[] = { -1, AT_FDCWD, INT_MIN };
        _cleanup_(closep) int plain = manifest_pipe(ROOT FILE_OBJECT("a") FILE_OBJECT("b") TRAILER);
        _cleanup_(closep) int passed = manifest_file(SIGNED), taken = manifest_pipe(SIGNED);
        _cleanup_(closep) int one = manifest_file(SIGNED);
        _cleanup_(closep) int late = manifest_file(FILE_AFTER_SIGNATURE);
        _cleanup_(closep) int late_passed = manifest_pipe(FILE_AFTER_SIGNATURE);
        _cleanup_(closep) int cut = manifest_file(ROOT FILE_OBJECT("a"));
        _cleanup_(closep) int cut_taken = manifest_file(ROOT FILE_OBJECT("a") SIGNATURE_OBJECT("openpgp"));
        _cleanup_(closep) int cut_passed = manifest_pipe(ROOT FILE_OBJECT("a") SIGNATURE_OBJECT("openpgp"));
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL, *none = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *file = NULL;
        _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *signature = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        const uapi16_signature_object *mine;
        const uapi16_file_object *root = NULL;
        int r;

        /* A reader needs a descriptor and a pointer to be stored in. */
        check_misuse(uapi16_reader_open(plain, NULL, &e), &e, EINVAL);
        check_eq(uapi16_reader_open(plain, NULL, NULL), -EINVAL);
        for (size_t i = 0; i < ELEMENTSOF(no_descriptors); i++)
                check_misuse(uapi16_reader_open(no_descriptors[i], &none, &e), &e, EBADF);
        check(!none);
        check(!uapi16_reader_free(NULL));

        /* A manifest without signature objects, which comes through a
         * pipe: its root, its file objects, and its end. Making the reader
         * reads nothing, so it has no root until the first read, and none
         * of what the root says. A caller can't ask for signature objects
         * before the file objects or while they come, and a call that is
         * not valid reads nothing. The root goes to no object of the
         * caller: uapi16_reader_root() hands it out. At its end the
         * manifest has no signature objects: a caller that asks is told
         * that the manifest ended, as often as it asks, and keeps the
         * object it has, as it is. */
        check_eq(uapi16_reader_open(plain, &reader, &e), 0);
        check(reader && !e);
        check_eq(uapi16_reader_root(reader, &root), -ENODATA);
        check(!root);
        check_misuse(uapi16_reader_next_signature(reader, &signature, &e), &e, EINVAL);
        check_misuse(uapi16_reader_next(NULL, &file, &e), &e, EINVAL);
        check_misuse(uapi16_reader_next(reader, NULL, &e), &e, EINVAL);
        check_misuse(uapi16_reader_next_signature(NULL, &signature, &e), &e, EINVAL);
        check_misuse(uapi16_reader_next_signature(reader, NULL, &e), &e, EINVAL);
        check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_ROOT);
        check(!file && !e);
        check_eq(uapi16_reader_root(reader, &root), 0);
        check_str(name_of(root), "");
        check(uapi16_file_object_has_feature(root, UAPI16_FEATURE_MODE));
        check_eq(uapi16_file_object_check_validity(root, 0, NULL), 0);
        check_misuse(uapi16_reader_next_signature(reader, &signature, &e), &e, EINVAL);
        check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_FILE);
        check_str(name_of(file), "a");
        file = uapi16_file_object_free(file);
        check_eq(uapi16_reader_next_signature(reader, &signature, NULL), -EINVAL);
        check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_FILE);
        check_str(name_of(file), "b");
        file = uapi16_file_object_free(file);
        check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_END);
        check_eq(uapi16_reader_next_signature(reader, &signature, &e), UAPI16_READ_END);
        check(!signature && !e);
        check_eq(uapi16_signature_object_new("mine", &signature), 0);
        mine = signature;
        for (int again = 0; again < 2; again++) {
                check_eq(uapi16_reader_next_signature(reader, &signature, &e), UAPI16_READ_END);
                check(signature == mine);
                check_str(mechanism_of(signature), "mine");
        }
        signature = uapi16_signature_object_free(signature);
        check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_END);
        check(!file && !e);
        reader = uapi16_reader_free(reader);
        check(!reader);

        /* Signature objects that are passed over: the file objects end
         * where they begin, and the next call reads on to the trailer. */
        check_eq(uapi16_reader_open(passed, &reader, &e), 0);
        read_root(reader);
        check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_FILE);
        file = uapi16_file_object_free(file);
        check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_SIGNATURES_BEGIN);
        check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_END);
        reader = uapi16_reader_free(reader);

        /* Signature objects that are read, each once, up to the trailer. */
        check_eq(uapi16_reader_open(taken, &reader, &e), 0);
        read_root(reader);
        check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_FILE);
        file = uapi16_file_object_free(file);
        check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_SIGNATURES_BEGIN);
        check_eq(uapi16_reader_next_signature(reader, &signature, &e), UAPI16_READ_SIGNATURE);
        check_str(mechanism_of(signature), "openpgp");
        signature = uapi16_signature_object_free(signature);
        check_eq(uapi16_reader_next_signature(reader, &signature, &e), UAPI16_READ_SIGNATURE);
        check_str(mechanism_of(signature), "pkcs7");
        signature = uapi16_signature_object_free(signature);
        check_eq(uapi16_reader_next_signature(reader, &signature, &e), UAPI16_READ_END);
        reader = uapi16_reader_free(reader);

        /* One that is read, and the rest passed over. */
        check_eq(uapi16_reader_open(one, &reader, &e), 0);
        read_root(reader);
        check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_FILE);
        file = uapi16_file_object_free(file);
        check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_SIGNATURES_BEGIN);
        check_eq(uapi16_reader_next_signature(reader, &signature, &e), UAPI16_READ_SIGNATURE);
        check_str(mechanism_of(signature), "openpgp");
        signature = uapi16_signature_object_free(signature);
        check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_END);
        reader = uapi16_reader_free(reader);
        check(!e);

        /* A file object after a signature object is one that no signature
         * covers. A reader that reads the signature objects refuses it,
         * and takes nothing more. */
        check_eq(uapi16_reader_open(late, &reader, &e), 0);
        read_root(reader);
        check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_FILE);
        file = uapi16_file_object_free(file);
        check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_SIGNATURES_BEGIN);
        check_eq(uapi16_reader_next_signature(reader, &signature, &e), UAPI16_READ_SIGNATURE);
        signature = uapi16_signature_object_free(signature);
        r = uapi16_reader_next_signature(reader, &signature, &e);
        check_record(e, RECORD_AFTER_SIGNATURE);
        check_broken(r, &e, "fileAfterSignature");
        check_read_ended(uapi16_reader_next_signature(reader, &signature, &e), &e,
                         RECORD_AFTER_SIGNATURE, NULL, SAID_FILE_AFTER_SIGNATURE);
        check_read_ended(uapi16_reader_next(reader, &file, &e), &e,
                         RECORD_AFTER_SIGNATURE, NULL, SAID_FILE_AFTER_SIGNATURE);
        check_eq(uapi16_reader_next_signature(reader, &signature, NULL), -ESTALE);
        check_eq(uapi16_reader_next(reader, &file, NULL), -ESTALE);
        /* A call that is not valid fails for that still. */
        check_misuse(uapi16_reader_next(reader, NULL, &e), &e, EINVAL);
        check_misuse(uapi16_reader_next_signature(reader, NULL, &e), &e, EINVAL);
        reader = uapi16_reader_free(reader);

        /* So does one that passes over them. */
        check_eq(uapi16_reader_open(late_passed, &reader, &e), 0);
        read_root(reader);
        check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_FILE);
        file = uapi16_file_object_free(file);
        check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_SIGNATURES_BEGIN);
        r = uapi16_reader_next(reader, &file, &e);
        check_record(e, RECORD_AFTER_SIGNATURE);
        check_broken(r, &e, "fileAfterSignature");
        check_read_ended(uapi16_reader_next(reader, &file, &e), &e,
                         RECORD_AFTER_SIGNATURE, NULL, SAID_FILE_AFTER_SIGNATURE);
        check_read_ended(uapi16_reader_next_signature(reader, &signature, &e), &e,
                         RECORD_AFTER_SIGNATURE, NULL, SAID_FILE_AFTER_SIGNATURE);
        reader = uapi16_reader_free(reader);

        /* A manifest that ends without its trailer is truncated: after
         * its file objects, and after its signature objects, read or
         * passed over. */
        check_eq(uapi16_reader_open(cut, &reader, &e), 0);
        read_root(reader);
        check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_FILE);
        file = uapi16_file_object_free(file);
        check_broken(uapi16_reader_next(reader, &file, &e), &e, "noTrailer");
        check_read_ended(uapi16_reader_next(reader, &file, &e), &e, NO_RECORD, NULL, SAID_NO_TRAILER);
        check_read_ended(uapi16_reader_next_signature(reader, &signature, &e), &e, NO_RECORD, NULL, SAID_NO_TRAILER);
        reader = uapi16_reader_free(reader);
        check_eq(uapi16_reader_open(cut_taken, &reader, &e), 0);
        read_root(reader);
        check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_FILE);
        file = uapi16_file_object_free(file);
        check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_SIGNATURES_BEGIN);
        check_eq(uapi16_reader_next_signature(reader, &signature, &e), UAPI16_READ_SIGNATURE);
        signature = uapi16_signature_object_free(signature);
        check_broken(uapi16_reader_next_signature(reader, &signature, &e), &e, "noTrailer");
        check_read_ended(uapi16_reader_next_signature(reader, &signature, &e), &e, NO_RECORD, NULL, SAID_NO_TRAILER);
        check_read_ended(uapi16_reader_next(reader, &file, &e), &e, NO_RECORD, NULL, SAID_NO_TRAILER);
        reader = uapi16_reader_free(reader);
        check_eq(uapi16_reader_open(cut_passed, &reader, &e), 0);
        read_root(reader);
        check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_FILE);
        file = uapi16_file_object_free(file);
        check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_SIGNATURES_BEGIN);
        check_broken(uapi16_reader_next(reader, &file, &e), &e, "noTrailer");
        check_read_ended(uapi16_reader_next(reader, &file, &e), &e, NO_RECORD, NULL, SAID_NO_TRAILER);
        check(!e);
}

/* A reader of a descriptor that does not block fails with EAGAIN while
 * there is nothing to read, from the first byte on: making the reader reads
 * nothing, and the root comes from a read as well. That does not end it: it
 * lost nothing, and it reads on with the next call, also where half a
 * record came in between. EAGAIN stores no error, so the same pointer to
 * NULL goes to every call, as in an event loop. The object of the caller
 * stays as it is until a file object comes. */
static void test_no_blocking(void) {
        static const char *const root_pieces[] = { "\x1e{\"mediaType\":", "\"application/vnd.uapi.16.manifest\"}\n" RS };
        static const char begin[] = "{\"name\":\"a\"}\n" RS;
        static const char half[] = "{\"name\":\"b\",";
        /* The rest of "b", a signature object and the start of the trailer,
         * whose record ends with the input. */
        static const char rest[] = "\"size\":7}\n" SIGNATURE_OBJECT("pkcs7") RS;
        static const char trailer[] = "{\"mediaType\":\"application/vnd.uapi.16.trailer\"}\n";
        _cleanup_(closep) int from = -1, into = -1;
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *file = NULL;
        _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *signature = NULL;
        uapi16_error *e = NULL;
        uint64_t size = 0;

        {
                int ends[2];

                check_eq(pipe2(ends, O_CLOEXEC | O_NONBLOCK), 0);
                from = ends[0];
                into = ends[1];
        }

        /* An empty pipe makes a reader, which has nothing to read yet, not
         * even the root, and then half of the record of the root. */
        check_eq(uapi16_reader_open(from, &reader, &e), 0);
        check_eq(uapi16_reader_next(reader, &file, &e), -EAGAIN);
        check(!e && !file);
        check_eq(uapi16_reader_next(reader, &file, &e), -EAGAIN);
        for (size_t i = 0; i < ELEMENTSOF(root_pieces); i++) {
                check_eq(uapi16_reader_root(reader, &(const uapi16_file_object *) { NULL }), -ENODATA);
                check_eq(write(into, root_pieces[i], strlen(root_pieces[i])), (ssize_t) strlen(root_pieces[i]));
                if (i + 1 < ELEMENTSOF(root_pieces))
                        check_eq(uapi16_reader_next(reader, &file, &e), -EAGAIN);
        }
        check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_ROOT);
        check(!e && !file);
        check_eq(uapi16_reader_next(reader, &file, &e), -EAGAIN);
        check_eq(write(into, begin, strlen(begin)), (ssize_t) strlen(begin));
        check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_FILE);
        check_str(name_of(file), "a");
        for (int with_half = 0; with_half < 2; with_half++) {
                if (with_half)
                        check_eq(write(into, half, strlen(half)), (ssize_t) strlen(half));
                check_eq(uapi16_reader_next(reader, &file, &e), -EAGAIN);
                check(!e);
                check_eq(uapi16_reader_next(reader, &file, NULL), -EAGAIN);
                check_str(name_of(file), "a");
        }
        check_eq(write(into, rest, strlen(rest)), (ssize_t) strlen(rest));
        check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_FILE);
        check_str(name_of(file), "b");
        check_eq(uapi16_file_object_size(file, &size), 0);
        check_eq(size, 7);
        /* uapi16_reader_next_signature() waits the same way: the trailer is
         * the last record only once the input ended. */
        check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_SIGNATURES_BEGIN);
        check_eq(uapi16_reader_next_signature(reader, &signature, &e), UAPI16_READ_SIGNATURE);
        check_str(mechanism_of(signature), "pkcs7");
        check_eq(uapi16_reader_next_signature(reader, &signature, &e), -EAGAIN);
        check_eq(write(into, trailer, strlen(trailer)), (ssize_t) strlen(trailer));
        check_eq(uapi16_reader_next_signature(reader, &signature, &e), -EAGAIN);
        check(!e);
        check_eq(close(into), 0);
        into = -1;
        check_eq(uapi16_reader_next_signature(reader, &signature, &e), UAPI16_READ_END);
        check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_END);
        check(!e);
}

/*
 * What a reader says of its manifest as a whole: its root, what it
 * records, the order it declares and whether it may be used. And what it
 * says of a manifest that breaks a rule: which rule, in which record, of
 * which file and in which field.
 */
static void test_manifests(void) {
        _cleanup_(closep) int ordered = manifest_file(ROOT FILE_OBJECT("a") FILE_OBJECT("b") TRAILER);
        _cleanup_(closep) int unordered =
                manifest_file(ROOT_WITHOUT_ORDER FILE_OBJECT("b") FILE_OBJECT("a") TRAILER);
        _cleanup_(closep) int out_of_order = manifest_file(ROOT FILE_OBJECT("b") FILE_OBJECT("a") TRAILER);
        _cleanup_(closep) int misplaced = manifest_file(ROOT FILE_OBJECT("a") FILE_OBJECT("b/c") TRAILER);
        _cleanup_(closep) int featured =
                manifest_file(RS "{\"features\":[\"size\",\"mtime\"],"
                                 "\"mediaType\":\"application/vnd.uapi.16.manifest\"}\n"
                              RS "{\"mTimeNSec\":7,\"name\":\"a\",\"size\":3}\n"
                              RS "{\"mode\":420,\"name\":\"b\"}\n" TRAILER);
        _cleanup_(closep) int empty_contents =
                manifest_file(ROOT RS "{\"contents\":[],\"name\":\"d\",\"type\":\"dir\"}\n"
                              RS "{\"contents\":[],\"name\":\"e\"}\n" TRAILER);
        _cleanup_(closep) int token_zero =
                manifest_file(RS "{\"features\":[\"sha256\"],"
                                 "\"mediaType\":\"application/vnd.uapi.16.manifest\"}\n"
                              RS "{\"inodeToken\":0,\"name\":\"a\"}\n" TRAILER);
        _cleanup_(closep) int empty_file = scratch_file();
        _cleanup_(closep) int no_separator =
                manifest_file("{\"mediaType\":\"application/vnd.uapi.16.manifest\"}\n" TRAILER);
        _cleanup_(closep) int no_manifest =
                manifest_file(RS "{\"mediaType\":\"application/x-other\"}\n" TRAILER);
        _cleanup_(closep) int root_with_size =
                manifest_file(RS "{\"mediaType\":\"application/vnd.uapi.16.manifest\",\"size\":1}\n"
                              TRAILER);
        _cleanup_(closep) int data =
                manifest_file(ROOT RS "{\"contents\":[{\"literal\":\"aGVsbG8=\"}],\"name\":\"literal\"}\n"
                              RS "{\"name\":\"none\",\"size\":0}\n"
                              RS "{\"contents\":[{\"file\":\"blobs/1\"}],\"name\":\"other\"}\n"
                              RS "{\"name\":\"own\"}\n"
                              RS "{\"contents\":[{\"url\":\"https://example.com/x\"}],\"name\":\"remote\"}\n"
                              RS "{\"name\":\"without\",\"type\":\"fifo\"}\n" TRAILER);
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL, *none = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *file = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL, *again = NULL;
        const char *field, *problem;
        uapi16_sha256_digest_t hash;
        uint64_t number = 77;
        size_t size = 77;
        const uapi16_file_object *root = NULL;
        uapi16_order_t order = 77;
        const void *literal;
        int r;

        /* A manifest that declares its order and lists no features: it
         * records the default ones. Its root is the object with the empty
         * name, which says nothing here. */
        reader = open_reader(ordered);
        check_recorded(root_of(reader), FEATURES(DEFAULT_FEATURES));
        check_eq(order_of(root_of(reader)), UAPI16_ORDER_CODEPOINT);
        check_str(name_of(root_of(reader)), "");
        check_eq(type_of(root_of(reader)), S_IFDIR);
        check_stated(root_of(reader), features_none());
        reader = uapi16_reader_free(reader);

        /* No reader says nothing, and no root neither. */
        check_eq(uapi16_reader_root(NULL, &root), -EINVAL);
        check_recorded(NULL, features_none());
        check_eq(uapi16_file_object_order(NULL, &order), -EINVAL);
        check(!root && order == 77);

        /* A manifest that declares no order has a root without one, where a
         * caller that relies on one looks for it, unlike a new root. Its
         * file objects come in the order they are in. */
        reader = open_reader(unordered);
        check_eq(uapi16_file_object_order(root_of(reader), &order), -ENODATA);
        check_eq(uapi16_file_object_order(root_of(reader), NULL), -EINVAL);
        check_eq(order, 77);
        file = next_object(reader, "b");
        file = uapi16_file_object_free(file);
        file = next_object(reader, "a");
        file = uapi16_file_object_free(file);
        check_ends(reader);
        reader = uapi16_reader_free(reader);

        /* The reader holds the file objects to the order the manifest
         * declares: one that comes after one it sorts before is refused,
         * with the number of its record and its name. */
        reader = open_reader(out_of_order);
        file = next_object(reader, "b");
        file = uapi16_file_object_free(file);
        r = uapi16_reader_next(reader, &file, &e);
        check_record(e, 2);
        check_refused(r, &e, "outOfOrder", "a", NULL);
        check_read_ended(uapi16_reader_next(reader, &file, &e), &e, 2, "a", SAID_OUT_OF_ORDER);
        reader = uapi16_reader_free(reader);

        /* So is one that does not come right after the object of its
         * directory. */
        reader = open_reader(misplaced);
        file = next_object(reader, "a");
        file = uapi16_file_object_free(file);
        r = uapi16_reader_next(reader, &file, &e);
        check_record(e, 2);
        check_refused(r, &e, "misplaced", "b/c", NULL);
        reader = uapi16_reader_free(reader);

        /* A manifest that lists its features records those, and a file
         * object with a field of another one is refused for the field. The
         * names of a field and of a rule are constants of the library: the
         * same string every time, also once the error is freed. */
        reader = open_reader(featured);
        check_recorded(root_of(reader), FEATURES(UAPI16_FEATURE_SIZE, UAPI16_FEATURE_MTIME));
        check_eq(order_of(root_of(reader)), UAPI16_ORDER_NONE);
        file = next_object(reader, "a");
        check_eq(uapi16_file_object_mtime_nsec(file, &number), 0);
        check_eq(number, 7);
        check_stated(file, FEATURES(UAPI16_FEATURE_SIZE, UAPI16_FEATURE_MTIME));
        file = uapi16_file_object_free(file);
        r = uapi16_reader_next(reader, &file, &e);
        check_eq(r, -EBADMSG);
        check_eq(uapi16_error_kind(e), UAPI16_ERROR_MANIFEST);
        check_record(e, 2);
        check_str(uapi16_error_path(e), "b");
        field = uapi16_error_field(e);
        problem = problem_name(e);
        check_str(field, "mode");
        check_str(problem, "unlistedFeature");
        check(uapi16_error_field(e) == field && problem_name(e) == problem);
        reader = uapi16_reader_free(reader);
        reader = open_reader(featured);
        file = next_object(reader, "a");
        file = uapi16_file_object_free(file);
        check_eq(uapi16_reader_next(reader, &file, &again), -EBADMSG);
        check(again && again != e);
        check(uapi16_error_field(again) == field && problem_name(again) == problem);
        e = uapi16_error_free(e);
        again = uapi16_error_free(again);
        check_str(field, "mode");
        check_str(problem, "unlistedFeature");
        reader = uapi16_reader_free(reader);

        /* A field of a feature the manifest does not record is refused
         * whatever it holds: the token 0 says that a file has one name, and
         * is a field all the same. */
        reader = open_reader(token_zero);
        r = uapi16_reader_next(reader, &file, &e);
        check_record(e, 1);
        check_refused(r, &e, "unlistedFeature", "a", "inodeToken");
        reader = uapi16_reader_free(reader);

        /* Contents without an entry say what missing ones do of a
         * directory. A regular file with them is refused: they imply no
         * file, and nothing would say where its data is. */
        reader = open_reader(empty_contents);
        file = next_object(reader, "d");
        check_eq(source_kind_of(file), NO_SOURCE);
        file = uapi16_file_object_free(file);
        r = uapi16_reader_next(reader, &file, &e);
        check_record(e, 2);
        check_refused(r, &e, "contents", "e", "contents");
        reader = uapi16_reader_free(reader);

        /* What is no manifest fails the first read, which reads the root:
         * a file that holds nothing, one that does not start with a record
         * separator, one whose first object is not the root of a manifest,
         * and one whose root has what only another file object has. Making
         * the reader reads nothing, and so finds none of that. A reader that
         * failed so takes nothing more. */
        check_eq(uapi16_reader_open(empty_file, &none, &e), 0);
        check_broken(read_first(none, &e), &e, "empty");
        check_read_ended(read_first(none, &e), &e, NO_RECORD, NULL, "manifest contains no objects");
        none = uapi16_reader_free(none);
        check_eq(uapi16_reader_open(no_separator, &none, &e), 0);
        r = read_first(none, &e);
        check_record(e, 0);
        check_broken(r, &e, "recordSeparator");
        none = uapi16_reader_free(none);
        check_eq(uapi16_reader_open(no_manifest, &none, &e), 0);
        r = read_first(none, &e);
        check_record(e, 0);
        check_broken(r, &e, "mediaType");
        none = uapi16_reader_free(none);
        check_eq(uapi16_reader_open(root_with_size, &none, &e), 0);
        r = read_first(none, &e);
        check_record(e, 0);
        check_str(uapi16_error_field(e), "size");
        /* The error is about the root, which is the empty string, as for
         * a root that uapi16_writer_begin() and
         * uapi16_manifest_writer_add_object() refuse for the same rule. */
        check_str(uapi16_error_path(e), "");
        check_broken(r, &e, "fieldNotPermitted");
        check_eq(uapi16_reader_root(none, &(const uapi16_file_object *) { NULL }), -ENODATA);
        none = uapi16_reader_free(none);
        check_eq(uapi16_reader_open(empty_file, &none, NULL), 0);
        check_eq(read_first(none, NULL), -EBADMSG);
        none = uapi16_reader_free(none);

        /* Where the data of a file object is: in the manifest, in a file
         * next to it that the object names, in the file of its own name,
         * or at a URL. A FIFO has none. The size of data that is in the
         * manifest follows from it, and the hash of no data from the size
         * 0: the reader fills them in, and they are none of the fields of
         * the object. */
        reader = open_reader(data);
        file = next_object(reader, "literal");
        check_eq(source_kind_of(file), UAPI16_SOURCE_KIND_LITERAL);
        literal = literal_of(file, &size);
        check_same(literal, size, "hello", 5);
        check_eq(uapi16_file_object_size(file, &number), 0);
        check_eq(number, 5);
        check_stated(file, features_none());
        file = uapi16_file_object_free(file);
        file = next_object(reader, "none");
        check_eq(uapi16_file_object_sha256(file, &hash), 0);
        check_hash(&hash, SHA256_OF_NOTHING);
        check_stated(file, FEATURES(UAPI16_FEATURE_SIZE));
        file = uapi16_file_object_free(file);
        file = next_object(reader, "other");
        check_eq(source_kind_of(file), UAPI16_SOURCE_KIND_FILE);
        check(!literal_of(file, &size));
        check_eq(size, 0);
        file = uapi16_file_object_free(file);
        file = next_object(reader, "own");
        check_eq(source_kind_of(file), UAPI16_SOURCE_KIND_FILE);
        file = uapi16_file_object_free(file);
        file = next_object(reader, "remote");
        check_eq(source_kind_of(file), UAPI16_SOURCE_KIND_URL);
        check(!literal_of(file, &size));
        number = 77;
        check_eq(uapi16_file_object_size(file, &number), -ENODATA);
        check_eq(number, 77);
        file = uapi16_file_object_free(file);
        file = next_object(reader, "without");
        check_eq(type_of(file), S_IFIFO);
        check_eq(source_kind_of(file), NO_SOURCE);
        file = uapi16_file_object_free(file);
        check_ends(reader);
        check(!e);
}

/* The objects of a manifest in a directory with a window of its own, in one
 * that is revoked, and next to them, below a root with a window. */
#define NESTED_WINDOWS                                                                             \
        RS "{\"name\":\"d\",\"type\":\"dir\",\"validSinceUSec\":1100,\"validUntilUSec\":1900}\n"        \
        RS "{\"name\":\"d/e\",\"type\":\"dir\",\"validSinceUSec\":1200}\n"                         \
        RS "{\"name\":\"d/e/f\"}\n"                                                               \
        RS "{\"name\":\"d/g\"}\n"                                                                 \
        RS "{\"name\":\"r\",\"type\":\"dir\",\"validity\":\"revoked\"}\n"                          \
        RS "{\"name\":\"r/f\"}\n"                                                                 \
        RS "{\"name\":\"x\"}\n" TRAILER

/*
 * When a manifest and a file object may be used: not once they are
 * revoked, not before the time they are valid from, and not from the time
 * on that they are valid until. A file object is in the window of the
 * directories it is in and of the root as well, with a declared order and
 * without, and a copy of the manifest writes none of that.
 */
static void test_validity(void) {
        static const char *const before_g[] = { "d", "d/e", "d/e/f" };
        _cleanup_(closep) int windows =
                manifest_file(RS "{\"mediaType\":\"application/vnd.uapi.16.manifest\","
                                 "\"validSinceUSec\":1000,\"validUntilUSec\":2000}\n"
                              RS "{\"name\":\"a\",\"validity\":\"revoked\"}\n"
                              RS "{\"name\":\"b\",\"validSinceUSec\":1500,\"validUntilUSec\":1800}\n"
                              RS "{\"name\":\"c\"}\n" TRAILER);
        _cleanup_(closep) int nested =
                manifest_file(RS "{\"mediaType\":\"application/vnd.uapi.16.manifest\","
                                 "\"validSinceUSec\":1000,\"validUntilUSec\":2000}\n" NESTED_WINDOWS);
        _cleanup_(closep) int ordered =
                manifest_file(RS "{\"mediaType\":\"application/vnd.uapi.16.manifest\",\"order\":\"codepoint\","
                                 "\"validSinceUSec\":1000,\"validUntilUSec\":2000}\n" NESTED_WINDOWS);
        _cleanup_(closep) int revoked =
                manifest_file(RS "{\"mediaType\":\"application/vnd.uapi.16.manifest\","
                                 "\"validity\":\"revoked\"}\n"
                              RS "{\"name\":\"f\"}\n" TRAILER);
        _cleanup_(closep) int always = manifest_file(ROOT TRAILER);
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *file = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        const uapi16_file_object *root;
        int r;

        /* The window of the root is that of the manifest: the reader and
         * its root say the same of it. */
        reader = open_reader(windows);
        root = root_of(reader);
        /* An error about when a manifest may be used is about its root,
         * which is the empty string. */
        r = uapi16_file_object_check_validity(root, 999, &e);
        check_error(r, e, UAPI16_ERROR_NOT_YET_VALID, EKEYEXPIRED, "", 0);
        check_str(uapi16_error_message(e), "the manifest is not valid yet");
        e = uapi16_error_free(e);
        check_eq(uapi16_file_object_check_validity(root, 0, NULL), -EKEYEXPIRED);
        check_eq(uapi16_file_object_check_validity(root, 1000, &e), 0);
        check_eq(uapi16_file_object_check_validity(root, 1999, &e), 0);
        r = uapi16_file_object_check_validity(root, 2000, &e);
        check_error(r, e, UAPI16_ERROR_EXPIRED, EKEYEXPIRED, "", 0);
        e = uapi16_error_free(e);
        r = uapi16_file_object_check_validity(root, UINT64_MAX, &e);
        check_error(r, e, UAPI16_ERROR_EXPIRED, EKEYEXPIRED, "", 0);
        e = uapi16_error_free(e);

        /* A file object that is revoked is that at any time, and the error
         * is about it. */
        file = next_object(reader, "a");
        r = uapi16_file_object_check_validity(file, 0, &e);
        check_error(r, e, UAPI16_ERROR_REVOKED, EKEYREVOKED, "a", 0);
        e = uapi16_error_free(e);
        r = uapi16_file_object_check_validity(file, UINT64_MAX, &e);
        check_error(r, e, UAPI16_ERROR_REVOKED, EKEYREVOKED, "a", 0);
        e = uapi16_error_free(e);
        check_eq(uapi16_file_object_check_validity(file, 15, NULL), -EKEYREVOKED);
        file = uapi16_file_object_free(file);

        /* One with a window of its own: the time it is valid from is in
         * it, and the time it is valid until is not. */
        file = next_object(reader, "b");
        r = uapi16_file_object_check_validity(file, 1499, &e);
        check_error(r, e, UAPI16_ERROR_NOT_YET_VALID, EKEYEXPIRED, "b", 0);
        e = uapi16_error_free(e);
        check_eq(uapi16_file_object_check_validity(file, 1500, &e), 0);
        check_eq(uapi16_file_object_check_validity(file, 1799, &e), 0);
        r = uapi16_file_object_check_validity(file, 1800, &e);
        check_error(r, e, UAPI16_ERROR_EXPIRED, EKEYEXPIRED, "b", 0);
        e = uapi16_error_free(e);
        file = uapi16_file_object_free(file);

        /* One that says nothing is in the window of the manifest. */
        file = next_object(reader, "c");
        r = uapi16_file_object_check_validity(file, 999, &e);
        check_error(r, e, UAPI16_ERROR_NOT_YET_VALID, EKEYEXPIRED, "c", 0);
        e = uapi16_error_free(e);
        check_eq(uapi16_file_object_check_validity(file, 1000, &e), 0);
        r = uapi16_file_object_check_validity(file, 2000, &e);
        check_error(r, e, UAPI16_ERROR_EXPIRED, EKEYEXPIRED, "c", 0);
        e = uapi16_error_free(e);
        file = uapi16_file_object_free(file);
        check_ends(reader);
        reader = uapi16_reader_free(reader);

        /* The windows of the directories an object is in and of the root,
         * and whether they are revoked. An object made by hand is in none
         * of them. */
        for (size_t i = 0; i < 2; i++) {
                _cleanup_(closep) int copy = scratch_file();
                _cleanup_(uapi16_writer_freep) uapi16_writer *w = NULL;
                _cleanup_(freep) char *original = NULL, *copied = NULL;
                int fd = i == 0 ? nested : ordered;
                size_t original_size, copied_size;
                static const struct {
                        const char *name;
                        uint64_t before, from, until;
                        const char *not_yet, *expired;
                } inside[] = {
                        /* The window of d. */
                        { "d", 1099, 1100, 1900, "'d' is not valid yet", "'d' has expired" },
                        /* d/e starts later and ends with d. */
                        { "d/e", 1199, 1200, 1900, "'d/e' is not valid yet", "'d/e' is in 'd', which has expired" },
                        { "d/e/f", 1199, 1200, 1900, "'d/e/f' is in 'd/e', which is not valid yet",
                          "'d/e/f' is in 'd', which has expired" },
                        { "d/g", 1099, 1100, 1900, "'d/g' is in 'd', which is not valid yet",
                          "'d/g' is in 'd', which has expired" },
                        { "x", 999, 1000, 2000, "'x' is in the manifest, which is not valid yet",
                          "'x' is in the manifest, which has expired" },
                };

                reader = open_reader(fd);
                check_eq(order_of(root_of(reader)), i == 0 ? UAPI16_ORDER_NONE : UAPI16_ORDER_CODEPOINT);
                check_eq(new_and_begin(copy, root_of(reader), NULL, NULL, &w, &e), 0);
                for (size_t j = 0; j < ELEMENTSOF(inside); j++) {
                        file = next_object(reader, inside[j].name);
                        r = uapi16_file_object_check_validity(file, inside[j].before, &e);
                        check_error(r, e, UAPI16_ERROR_NOT_YET_VALID, EKEYEXPIRED, inside[j].name, 0);
                        check_str(uapi16_error_message(e), inside[j].not_yet);
                        e = uapi16_error_free(e);
                        check_eq(uapi16_file_object_check_validity(file, inside[j].from, &e), 0);
                        check_eq(uapi16_file_object_check_validity(file, inside[j].until - 1, &e), 0);
                        r = uapi16_file_object_check_validity(file, inside[j].until, &e);
                        check_error(r, e, UAPI16_ERROR_EXPIRED, EKEYEXPIRED, inside[j].name, 0);
                        check_str(uapi16_error_message(e), inside[j].expired);
                        e = uapi16_error_free(e);
                        check_eq(uapi16_writer_write_file(w, file, &e), 0);
                        file = uapi16_file_object_free(file);
                        if (strcmp(inside[j].name, "d/g") == 0) {
                                file = next_object(reader, "r");
                                check_eq(uapi16_file_object_check_validity(file, 1500, NULL), -EKEYREVOKED);
                                check_eq(uapi16_writer_write_file(w, file, &e), 0);
                                file = uapi16_file_object_free(file);
                                /* What is in r is revoked with it, at any
                                 * time. */
                                file = next_object(reader, "r/f");
                                r = uapi16_file_object_check_validity(file, 1500, &e);
                                check_error(r, e, UAPI16_ERROR_REVOKED, EKEYREVOKED, "r/f", 0);
                                check_str(uapi16_error_message(e), "'r/f' is in 'r', which is revoked");
                                e = uapi16_error_free(e);
                                check_eq(uapi16_file_object_check_validity(file, 999, NULL), -EKEYREVOKED);
                                check_eq(uapi16_writer_write_file(w, file, &e), 0);
                                file = uapi16_file_object_free(file);
                        }
                }
                check_ends(reader);
                reader = uapi16_reader_free(reader);
                check_eq(uapi16_writer_finish(w, &e), 0);
                original = read_all(fd, &original_size);
                copied = read_all(copy, &copied_size);
                check_same(copied, copied_size, original, original_size);
        }
        file = make_object("d/e/f");
        check_eq(uapi16_file_object_check_validity(file, 0, &e), 0);
        check_eq(uapi16_file_object_check_validity(file, UINT64_MAX, &e), 0);
        file = uapi16_file_object_free(file);
        /* An object keeps the windows while it stays in its directory, and
         * leaves them behind when it moves to another one. */
        reader = open_reader(nested);
        for (size_t i = 0; i < ELEMENTSOF(before_g); i++) {
                file = next_object(reader, before_g[i]);
                file = uapi16_file_object_free(file);
        }
        file = next_object(reader, "d/g");
        check_eq(uapi16_file_object_set_name(file, "d/h", NULL), 0);
        check_eq(uapi16_file_object_check_validity(file, 1950, NULL), -EKEYEXPIRED);
        check_eq(uapi16_file_object_set_name(file, "h", NULL), 0);
        check_eq(uapi16_file_object_check_validity(file, 1950, NULL), 0);
        check_eq(uapi16_file_object_check_validity(file, 2500, NULL), 0);
        file = uapi16_file_object_free(file);
        reader = uapi16_reader_free(reader);

        /* When an object may be used goes in and out one field at a time,
         * for the root as for any other object, and a writer of records
         * writes it. An object without validSinceUSec or validity reads 0
         * and UAPI16_VALIDITY_GOOD, and validUntilUSec is there where it was
         * set, 0 as well. A getter hands out the object's own field: the
         * window of the root that an object is in is in none of them. A
         * manifest writer takes the window of the root as well, as it does
         * in Rust. */
        {
                _cleanup_(closep) int written = scratch_file(), listed = scratch_file();
                _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *sorted = make_options();
                _cleanup_(uapi16_writer_freep) uapi16_writer *w = NULL;
                _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *listing = NULL;
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *root = make_object(""), *a = make_object("a");
                uapi16_validity_t state = 77;
                uint64_t usec = 77;

                /* An object made by hand says nothing and inherits
                 * nothing: it may be used at any time. A getter of a field
                 * that is not there stores nothing. */
                check_eq(uapi16_file_object_valid_since_usec(a, &usec), 0);
                check_eq(usec, 0);
                usec = 77;
                check_eq(uapi16_file_object_valid_until_usec(a, &usec), -ENODATA);
                check_eq(usec, 77);
                check_eq(uapi16_file_object_validity(a, &state), 0);
                check_eq(state, UAPI16_VALIDITY_GOOD);
                check_eq(uapi16_file_object_set_valid_since_usec(root, 1000), 0);
                check_eq(uapi16_file_object_set_valid_until_usec(root, 2000), 0);
                check_eq(uapi16_file_object_valid_since_usec(root, &usec), 0);
                check_eq(usec, 1000);
                check_eq(uapi16_file_object_valid_until_usec(root, &usec), 0);
                check_eq(usec, 2000);
                check_eq(uapi16_file_object_check_validity(root, 999, NULL), -EKEYEXPIRED);
                check_eq(uapi16_file_object_check_validity(root, 1000, NULL), 0);
                check_eq(uapi16_file_object_set_validity(a, UAPI16_VALIDITY_REVOKED), 0);
                check_eq(uapi16_file_object_validity(a, &state), 0);
                check_eq(state, UAPI16_VALIDITY_REVOKED);
                check_eq(uapi16_file_object_check_validity(a, 1500, NULL), -EKEYREVOKED);
                /* A state this library doesn't have can be one of a later
                 * library. It is refused, and changes nothing. */
                check_eq(uapi16_file_object_set_validity(a, 2), -EOPNOTSUPP);
                check_eq(uapi16_file_object_set_validity(a, UINT64_MAX), -EOPNOTSUPP);
                check_eq(uapi16_file_object_set_validity(NULL, 2), -EINVAL);
                check_eq(uapi16_file_object_check_validity(a, 1500, NULL), -EKEYREVOKED);
                /* An end of 0 is an end, and UAPI16_TIME_NONE takes the end
                 * away. */
                check_eq(uapi16_file_object_set_valid_until_usec(a, 0), 0);
                check_eq(uapi16_file_object_valid_until_usec(a, &usec), 0);
                check_eq(usec, 0);
                check_eq(uapi16_file_object_set_valid_until_usec(a, UAPI16_TIME_NONE), 0);
                check_eq(uapi16_file_object_valid_until_usec(a, &usec), -ENODATA);

                /* What a writer of records writes, a reader reads back. */
                check_eq(uapi16_file_object_set_order(root, UAPI16_ORDER_NONE), 0);
                check_eq(new_and_begin(written, root, NULL, NULL, &w, &e), 0);
                check_eq(uapi16_writer_write_file(w, a, &e), 0);
                check_eq(uapi16_writer_finish(w, &e), 0);
                w = uapi16_writer_free(w);
                reader = open_reader(written);
                check_eq(uapi16_file_object_check_validity(root_of(reader), 999, NULL), -EKEYEXPIRED);
                check_eq(uapi16_file_object_valid_since_usec(root_of(reader), &usec), 0);
                check_eq(usec, 1000);
                check_eq(uapi16_file_object_valid_until_usec(root_of(reader), &usec), 0);
                check_eq(usec, 2000);
                file = next_object(reader, "a");
                check_eq(uapi16_file_object_valid_since_usec(file, &usec), 0);
                check_eq(usec, 0);
                check_eq(uapi16_file_object_valid_until_usec(file, &usec), -ENODATA);
                check_eq(uapi16_file_object_validity(file, &state), 0);
                check_eq(state, UAPI16_VALIDITY_REVOKED);
                file = uapi16_file_object_free(file);
                check_ends(reader);
                reader = uapi16_reader_free(reader);

                /* What a manifest writer writes, a reader reads back. */
                check_eq(uapi16_manifest_writer_open(sorted, listed, &listing, &e), 0);
                check_eq(uapi16_manifest_writer_add_object(listing, root, &e), 0);
                check_eq(uapi16_manifest_writer_add_object(listing, a, &e), 0);
                check_eq(uapi16_manifest_writer_finish(listing, NULL, &e), 0);
                listing = uapi16_manifest_writer_free(listing);
                reader = open_reader(listed);
                check_eq(uapi16_file_object_check_validity(root_of(reader), 999, NULL), -EKEYEXPIRED);
                check_eq(uapi16_file_object_valid_since_usec(root_of(reader), &usec), 0);
                check_eq(usec, 1000);
                check_eq(uapi16_file_object_valid_until_usec(root_of(reader), &usec), 0);
                check_eq(usec, 2000);
                file = next_object(reader, "a");
                check_eq(uapi16_file_object_validity(file, &state), 0);
                check_eq(state, UAPI16_VALIDITY_REVOKED);
                file = uapi16_file_object_free(file);
                check_ends(reader);
                reader = uapi16_reader_free(reader);
        }

        /* A manifest that is revoked with everything in it, and one that
         * says nothing. */
        reader = open_reader(revoked);
        r = uapi16_file_object_check_validity(root_of(reader), 0, &e);
        check_error(r, e, UAPI16_ERROR_REVOKED, EKEYREVOKED, "", 0);
        e = uapi16_error_free(e);
        check_eq(uapi16_file_object_check_validity(root_of(reader), UINT64_MAX, NULL), -EKEYREVOKED);
        check_eq(uapi16_file_object_check_validity(root_of(reader), 1500, NULL), -EKEYREVOKED);
        file = next_object(reader, "f");
        r = uapi16_file_object_check_validity(file, 1500, &e);
        check_error(r, e, UAPI16_ERROR_REVOKED, EKEYREVOKED, "f", 0);
        check_str(uapi16_error_message(e), "'f' is in the manifest, which is revoked");
        e = uapi16_error_free(e);
        file = uapi16_file_object_free(file);
        reader = uapi16_reader_free(reader);
        reader = open_reader(always);
        check_eq(uapi16_file_object_check_validity(root_of(reader), 0, &e), 0);
        check_eq(uapi16_file_object_check_validity(root_of(reader), UINT64_MAX, &e), 0);
        check_misuse(uapi16_file_object_check_validity(NULL, 0, &e), &e, EINVAL);
        check_eq(uapi16_file_object_check_validity(NULL, 0, NULL), -EINVAL);
        check(!e);
}

/* Checks that `a` and `b` are both no string, or the same string. */
static void check_same_text(const char *a, const char *b) {
        check(!a == !b);
        if (a)
                check_str(a, b);
}

/*
 * Checks that the contents objects `a` and `b` say the same, through every
 * getter a contents object has: uapi16_contents_object_file(), _url(),
 * _literal(), _encoding(), _encoded_size(), _encoded_sha256(),
 * _original_size(), _original_sha256(), _offset(), _http_headers() and
 * _http_header(). A getter that fails for one fails the same way for the
 * other. The header fields can come in another order, as a writer writes
 * them in the order of their names.
 */
static void check_same_contents(const uapi16_contents_object *a, const uapi16_contents_object *b) {
        uapi16_sha256_digest_t hash_a = { .bytes = { 0 } }, hash_b = { .bytes = { 0 } };
        uint64_t number_a = 77, number_b = 77;
        size_t size_a = 77, size_b = 77;
        const void *bytes_a, *bytes_b;
        int r;

        check(a && b && a != b);
        check_same_text(file_of(a), file_of(b));
        check_same_text(url_of(a), url_of(b));
        bytes_a = contents_literal_of(a, &size_a);
        bytes_b = contents_literal_of(b, &size_b);
        check(!bytes_a == !bytes_b);
        check_eq(size_a, size_b);
        if (bytes_a)
                check_same(bytes_a, size_a, bytes_b, size_b);
        check_same_text(encoding_of(a), encoding_of(b));
        r = uapi16_contents_object_encoded_size(a, &number_a);
        check_eq(uapi16_contents_object_encoded_size(b, &number_b), r);
        check_eq(number_a, number_b);
        r = uapi16_contents_object_encoded_sha256(a, &hash_a);
        check_eq(uapi16_contents_object_encoded_sha256(b, &hash_b), r);
        check_same(&hash_a, sizeof(hash_a), &hash_b, sizeof(hash_b));
        r = uapi16_contents_object_original_size(a, &number_a);
        check_eq(uapi16_contents_object_original_size(b, &number_b), r);
        check_eq(number_a, number_b);
        r = uapi16_contents_object_original_sha256(a, &hash_a);
        check_eq(uapi16_contents_object_original_sha256(b, &hash_b), r);
        check_same(&hash_a, sizeof(hash_a), &hash_b, sizeof(hash_b));
        r = uapi16_contents_object_offset(a, &number_a);
        check_eq(uapi16_contents_object_offset(b, &number_b), r);
        check_eq(number_a, number_b);
        r = uapi16_contents_object_http_headers(a, &size_a);
        check_eq(uapi16_contents_object_http_headers(b, &size_b), r);
        check_eq(size_a, size_b);
        for (size_t i = 0; r == 0 && i < size_a; i++) {
                const char *name_a = NULL, *value_a = NULL;
                size_t found = 0;

                check_eq(http_header_of(a, i, &name_a, &value_a), 0);
                for (size_t j = 0; j < size_b; j++) {
                        const char *name_b = NULL, *value_b = NULL;

                        check_eq(http_header_of(b, j, &name_b, &value_b), 0);
                        if (strcmp(name_a, name_b) == 0) {
                                check_str(value_a, value_b);
                                found++;
                        }
                }
                check_eq(found, 1);
        }
}

/*
 * Checks that the file objects `a` and `b` have the same sources, of every
 * kind, with what each says of its data and the same plans. The header
 * fields of a URL are those of its contents object, which can come in
 * another order, see check_same_contents().
 */
static void check_same_sources(const uapi16_file_object *a, const uapi16_file_object *b) {
        size_t cursor_a = 0, cursor_b = 0;

        for (;;) {
                uapi16_source_t s_a, s_b;
                int r = uapi16_file_object_next_source(a, SOURCE_KINDS, &cursor_a, &s_a, sizeof(s_a));

                check_eq(uapi16_file_object_next_source(b, SOURCE_KINDS, &cursor_b, &s_b, sizeof(s_b)), r);
                if (r == 0)
                        break;
                check_eq(s_a.mask, s_b.mask);
                check_eq(s_a.index, s_b.index);
                check_eq(s_a.kind, s_b.kind);
                check_eq(s_a.flags, s_b.flags);
                check_eq(s_a.refused, s_b.refused);
                check_same_text(s_a.file, s_b.file);
                check_same_text(s_a.url, s_b.url);
                check_eq(s_a.n_http_headers, s_b.n_http_headers);
                check(!s_a.literal == !s_b.literal);
                if (s_a.literal)
                        check_same(s_a.literal, s_a.literal_size, s_b.literal, s_b.literal_size);
                check_same_text(s_a.encoding, s_b.encoding);
                check_eq(s_a.encoded_size, s_b.encoded_size);
                check_same(&s_a.encoded_sha256, sizeof(s_a.encoded_sha256), &s_b.encoded_sha256,
                           sizeof(s_b.encoded_sha256));
                check_eq(s_a.original_size, s_b.original_size);
                check_same(&s_a.original_sha256, sizeof(s_a.original_sha256), &s_b.original_sha256,
                           sizeof(s_b.original_sha256));
                check_eq(s_a.offset, s_b.offset);
                check_eq(s_a.stored_offset, s_b.stored_offset);
                check_eq(s_a.stored_size, s_b.stored_size);
                check_same(&s_a.stored_sha256, sizeof(s_a.stored_sha256), &s_b.stored_sha256,
                           sizeof(s_b.stored_sha256));
                check_eq(s_a.decoded_size, s_b.decoded_size);
                check_same(&s_a.decoded_sha256, sizeof(s_a.decoded_sha256), &s_b.decoded_sha256,
                           sizeof(s_b.decoded_sha256));
                check_eq(s_a.cut_offset, s_b.cut_offset);
                check_eq(s_a.data_size, s_b.data_size);
                check_same(&s_a.data_sha256, sizeof(s_a.data_sha256), &s_b.data_sha256, sizeof(s_b.data_sha256));
        }
}

/*
 * Checks that the file objects `a` and `b` say the same, through every
 * getter a file object has: uapi16_file_object_name(), _type(), _mode(),
 * _uid(), _gid(), _user_name(), _group_name(), _mtime_nsec(), _size(),
 * _sha256(), _major(), _minor(), _inode_token(), _user_xattrs(),
 * _user_xattr(), _read_only(), _inode_flags(), _dos_attributes(),
 * _contents(), _contents_object(), _symlink_target(), _next_source(),
 * _fs_label(), _fs_uuid(), _fat_serial(), _stated_feature() and
 * _check_validity(), and their contents objects through every getter of
 * theirs. A getter that fails for one fails the same way for the other.
 */
static void check_same_object(const uapi16_file_object *a, const uapi16_file_object *b) {
        static const uint64_t times[] = { 0, 15, 25, UINT64_MAX };
        uapi16_sha256_digest_t hash_a = { .bytes = { 0 } }, hash_b = { .bytes = { 0 } };
        uapi16_uuid_t uuid_a = { .bytes = { 0 } }, uuid_b = { .bytes = { 0 } };
        uint32_t small_a = 77, small_b = 77;
        uapi16_flags_t flags_a, flags_b;
        uint64_t number_a = 77, number_b = 77;
        uapi16_inode_token_t token_a = 77, token_b = 77;
        size_t count_a = 0, count_b = 0, size_a = 77, size_b = 77;
        const void *bytes_a, *bytes_b;
        int r;

        check(a && b && a != b);
        check_same_text(name_of(a), name_of(b));
        check_eq(type_of(a), type_of(b));
        r = uapi16_file_object_mode(a, &small_a);
        check_eq(uapi16_file_object_mode(b, &small_b), r);
        check_eq(small_a, small_b);
        r = uapi16_file_object_uid(a, &small_a);
        check_eq(uapi16_file_object_uid(b, &small_b), r);
        check_eq(small_a, small_b);
        r = uapi16_file_object_gid(a, &small_a);
        check_eq(uapi16_file_object_gid(b, &small_b), r);
        check_eq(small_a, small_b);
        check_same_text(user_name_of(a), user_name_of(b));
        check_same_text(group_name_of(a), group_name_of(b));
        r = uapi16_file_object_mtime_nsec(a, &number_a);
        check_eq(uapi16_file_object_mtime_nsec(b, &number_b), r);
        check_eq(number_a, number_b);
        r = uapi16_file_object_size(a, &number_a);
        check_eq(uapi16_file_object_size(b, &number_b), r);
        check_eq(number_a, number_b);
        r = uapi16_file_object_sha256(a, &hash_a);
        check_eq(uapi16_file_object_sha256(b, &hash_b), r);
        check_eq(memcmp(&hash_a, &hash_b, sizeof(hash_a)), 0);
        r = uapi16_file_object_major(a, &number_a);
        check_eq(uapi16_file_object_major(b, &number_b), r);
        check_eq(number_a, number_b);
        r = uapi16_file_object_minor(a, &number_a);
        check_eq(uapi16_file_object_minor(b, &number_b), r);
        check_eq(number_a, number_b);
        r = uapi16_file_object_inode_token(a, &token_a);
        check_eq(uapi16_file_object_inode_token(b, &token_b), r);
        check_eq(token_a, token_b);
        r = uapi16_file_object_user_xattrs(a, &count_a);
        check_eq(uapi16_file_object_user_xattrs(b, &count_b), r);
        check_eq(count_a, count_b);
        /* One more than there are: both have none of that number. */
        for (size_t i = 0; i <= count_a; i++) {
                const char *name_a = NULL, *name_b = NULL;

                bytes_a = bytes_b = NULL;
                size_a = size_b = 77;
                r = user_xattr_of(a, i, &name_a, &bytes_a, &size_a);
                check_eq(r, i < count_a ? 0 : -EINVAL);
                check_eq(user_xattr_of(b, i, &name_b, &bytes_b, &size_b), r);
                check_same_text(name_a, name_b);
                check_eq(size_a, size_b);
                if (r == 0)
                        check_same(bytes_a, size_a, bytes_b, size_b);
        }
        check_eq(read_only_of(a), read_only_of(b));
        flags_a = flags_b = FLAGS(77, 77);
        r = uapi16_file_object_inode_flags(a, &flags_a);
        check_eq(uapi16_file_object_inode_flags(b, &flags_b), r);
        check_eq(flags_a.stated, flags_b.stated);
        check_eq(flags_a.set, flags_b.set);
        flags_a = flags_b = FLAGS(77, 77);
        r = uapi16_file_object_dos_attributes(a, &flags_a);
        check_eq(uapi16_file_object_dos_attributes(b, &flags_b), r);
        check_eq(flags_a.stated, flags_b.stated);
        check_eq(flags_a.set, flags_b.set);
        count_a = count_b = 77;
        r = uapi16_file_object_contents(a, &count_a);
        check_eq(uapi16_file_object_contents(b, &count_b), r);
        check_eq(count_a, count_b);
        for (size_t i = 0; r == 0 && i < count_a; i++) {
                const uapi16_contents_object *contents_a = NULL, *contents_b = NULL;

                check_eq(uapi16_file_object_contents_object(a, i, &contents_a), 0);
                check_eq(uapi16_file_object_contents_object(b, i, &contents_b), 0);
                check_same_contents(contents_a, contents_b);
        }
        size_a = size_b = 77;
        bytes_a = symlink_target_of(a, &size_a);
        bytes_b = symlink_target_of(b, &size_b);
        check(!bytes_a == !bytes_b);
        check_eq(size_a, size_b);
        if (bytes_a)
                check_same(bytes_a, size_a, bytes_b, size_b);
        check_same_sources(a, b);
        check_same_text(fs_label_of(a), fs_label_of(b));
        r = uapi16_file_object_fs_uuid(a, &uuid_a);
        check_eq(uapi16_file_object_fs_uuid(b, &uuid_b), r);
        check_eq(memcmp(&uuid_a, &uuid_b, sizeof(uuid_a)), 0);
        small_a = small_b = 77;
        r = uapi16_file_object_fat_serial(a, &small_a);
        check_eq(uapi16_file_object_fat_serial(b, &small_b), r);
        check_eq(small_a, small_b);
        check_same_stated(a, b);
        for (size_t i = 0; i < ELEMENTSOF(times); i++) {
                r = uapi16_file_object_check_validity(a, times[i], NULL);
                check_eq(uapi16_file_object_check_validity(b, times[i], NULL), r);
        }
}

/*
 * Checks that the file object `o` has the name `name`, is a regular file,
 * and has nothing else: every getter of a field says that there is none,
 * each in its way.
 */
static void check_bare_object(const uapi16_file_object *o, const char *name) {
        uapi16_sha256_digest_t hash = { .bytes = { 0 } };
        uapi16_uuid_t uuid = { .bytes = { 0 } };
        uint32_t small = 77;
        uapi16_flags_t flags = FLAGS(77, 77);
        uint64_t number = 77;
        uapi16_inode_token_t token = 77;
        size_t count = 77, size = 77, contents_count = 77;
        const char *xattr = NULL;
        const uapi16_contents_object *contents = NULL;
        const void *value = NULL;

        check_str(name_of(o), name);
        check_eq(type_of(o), S_IFREG);
        check_eq(uapi16_file_object_mode(o, &small), -ENODATA);
        check_eq(uapi16_file_object_uid(o, &small), -ENODATA);
        check_eq(uapi16_file_object_gid(o, &small), -ENODATA);
        check(!user_name_of(o));
        check(!group_name_of(o));
        check_eq(uapi16_file_object_mtime_nsec(o, &number), -ENODATA);
        check_eq(uapi16_file_object_size(o, &number), -ENODATA);
        check_eq(uapi16_file_object_sha256(o, &hash), -ENODATA);
        check_eq(uapi16_file_object_major(o, &number), -ENODATA);
        check_eq(uapi16_file_object_minor(o, &number), -ENODATA);
        check_eq(uapi16_file_object_inode_token(o, &token), -ENODATA);
        check_eq(uapi16_file_object_user_xattrs(o, &count), -ENODATA);
        check_eq(user_xattr_of(o, 0, &xattr, &value, &size), -EINVAL);
        check_eq(read_only_of(o), UAPI16_READ_ONLY_UNSTATED);
        check_eq(uapi16_file_object_inode_flags(o, &flags), 0);
        check_eq(flags.stated, 0);
        check_eq(flags.set, 0);
        flags = FLAGS(77, 77);
        check_eq(uapi16_file_object_dos_attributes(o, &flags), 0);
        check_eq(flags.stated, 0);
        check_eq(flags.set, 0);
        /* The data of a regular file that says nothing is in the file of
         * its own name, which takes no contents object. */
        check_eq(source_kind_of(o), UAPI16_SOURCE_KIND_FILE);
        check_eq(uapi16_file_object_contents(o, &contents_count), 0);
        check_eq(contents_count, 0);
        check_eq(uapi16_file_object_contents_object(o, 0, &contents), -EINVAL);
        check(!literal_of(o, &size));
        check_eq(size, 0);
        check(!fs_label_of(o));
        check_eq(uapi16_file_object_fs_uuid(o, &uuid), -ENODATA);
        check_eq(uapi16_file_object_fat_serial(o, &small), -ENODATA);
        check_stated(o, features_none());
        check_eq(uapi16_file_object_check_validity(o, 0, NULL), 0);
        check_eq(uapi16_file_object_check_validity(o, UINT64_MAX, NULL), 0);
        /* None of the getters that failed stored anything. */
        check_eq(small, 77);
        check_eq(number, 77);
        check_eq(token, 77);
        check_eq(count, 77);
        check(!xattr && !contents && !value && hash.bytes[0] == 0 && uuid.bytes[0] == 0);
}

/* How many records fill_writer() writes at most, and how many it writes
 * at least before a pipe or a small file system is full. */
#define FILL_RECORDS_MAX 100000
#define FILL_RECORDS_MIN 1

/* How many bytes there are in the file `fd`, or to read from it if it is
 * a pipe. */
static off_t bytes_in(int fd) {
        struct stat st;
        int n;

        check_eq(fstat(fd, &st), 0);
        if (S_ISREG(st.st_mode))
                return st.st_size;
        check_eq(ioctl(fd, FIONREAD, &n), 0);
        return n;
}

/* Writes file objects with names of `size` bytes to `w` until a write
 * fails, which it does with the errno `full`: an error of the kind
 * UAPI16_ERROR_IO about the record and the file object that were not
 * written. The writer takes nothing more after that: the object that
 * failed, another one and the end are all UAPI16_ERROR_ENDED about that
 * record and that object, which say what the write failed with, and none
 * of them writes anything to what `look` shows, the file of the writer or
 * the other end of its pipe. Stores in `written` how many bytes are there,
 * and returns how many records were written. */
static int fill_writer(uapi16_writer *w, size_t size, int full, int look, off_t *written) {
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *other = make_object("zz");
        _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *signature = NULL;
        char name[UAPI16_NAME_MAX + 1];

        check(size >= 8 && size <= UAPI16_NAME_MAX);
        check_eq(uapi16_signature_object_new("mechanism", &signature), 0);
        for (int i = 0; i < FILL_RECORDS_MAX; i++) {
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *o = NULL;
                uint64_t record = 0;
                int r;

                memset(name, 'x', size);
                name[size] = 0;
                check_eq(snprintf(name, 8, "%07d", i), 7);
                name[7] = 'x';
                o = make_object(name);
                r = uapi16_writer_write_file(w, o, &e);
                if (r == 0)
                        continue;
                /* The error names the record that was not written, the
                 * root being record 0. */
                check_error(r, e, UAPI16_ERROR_IO, full, name, CHECK_RECORD);
                check_eq(uapi16_error_record_number(e, &record), 0);
                check_eq(record, (uint64_t) i + 1);
                e = uapi16_error_free(e);
                *written = bytes_in(look);
                check_write_ended(uapi16_writer_write_file(w, o, &e), &e, record, name, strerror(full));
                check_write_ended(uapi16_writer_write_file(w, other, &e), &e, record, name, strerror(full));
                check_write_ended(uapi16_writer_write_signature(w, signature, &e), &e, record, name, strerror(full));
                check_write_ended(uapi16_writer_finish(w, &e), &e, record, name, strerror(full));
                check_write_ended(uapi16_writer_write_file(w, o, &e), &e, record, name, strerror(full));
                check_eq(bytes_in(look), *written);
                return i;
        }
        check(false);
        return -1;
}

/* Reads what a writer wrote to `fd` before a write of it failed. It is no
 * manifest: a reader does not come to its end. */
static void check_no_manifest(int fd) {
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *o = NULL;
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        int r = uapi16_reader_open(fd, &reader, &e);

        while (r >= 0) {
                r = uapi16_reader_next(reader, &o, &e);
                check(r != UAPI16_READ_END && r != UAPI16_READ_SIGNATURES_BEGIN);
        }
        check(e);
}

/* A writer of records on a pipe that does not block, which is full after
 * a while: with records that fit the pipe, and with one that is larger
 * than the pipe, of which a part is written. */
static void failed_write_to_a_pipe(size_t size, int least) {
        _cleanup_(uapi16_writer_freep) uapi16_writer *w = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        _cleanup_(closep) int out = -1, in = -1;
        off_t written;
        int ends[2];

        check_eq(pipe2(ends, O_CLOEXEC | O_NONBLOCK), 0);
        in = ends[0];
        out = ends[1];
        check(fcntl(out, F_SETPIPE_SZ, sysconf(_SC_PAGESIZE)) > 0);
        check_eq(new_and_begin(out, NULL, NULL, NULL, &w, &e), 0);
        check(fill_writer(w, size, EAGAIN, in, &written) >= least);
        w = uapi16_writer_free(w);
        check_eq(bytes_in(in), written);
        check_eq(close(out), 0);
        out = -1;
        check_eq(fcntl(in, F_SETFL, 0), 0);
        check_no_manifest(in);
}

/* What the child of test_failed_writes() does: in a user and a mount
 * namespace of its own it mounts a small tmpfs at `target`, and writes
 * records to a file on it until the file system is full. */
static int failed_write_in_namespace(const char *target, uid_t uid, gid_t gid) {
        _cleanup_(uapi16_writer_freep) uapi16_writer *w = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        _cleanup_(closep) int dir = -1, out = -1;
        off_t written;

        if (!own_namespace(uid, gid) || mount("none", target, "tmpfs", 0, "size=64k") < 0)
                return EXIT_SKIPPED;
        dir = open(target, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        check(dir >= 0);
        out = openat(dir, "manifest", O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
        check(out >= 0);
        check_eq(new_and_begin(out, NULL, NULL, NULL, &w, &e), 0);
        check(fill_writer(w, UAPI16_NAME_MAX, ENOSPC, out, &written) >= FILL_RECORDS_MIN);
        w = uapi16_writer_free(w);
        check_eq(bytes_in(out), written);
        check_eq(lseek(out, 0, SEEK_SET), 0);
        check_no_manifest(out);
        return EXIT_SUCCESS;
}

/* A write of a writer of records that fails ends the writer: on a pipe
 * that does not block and is full, and on a file system that is full. The
 * call that failed says why, and every call after it fails as after
 * uapi16_writer_finish(), so that nothing passes for a manifest that lacks
 * a record. */
static void test_failed_writes(void) {
        _cleanup_(closep) int target = make_dir(tmp_fd, "failed-writes");
        char path[PATH_MAX];
        int status;
        pid_t pid;

        failed_write_to_a_pipe(16, FILL_RECORDS_MIN);
        failed_write_to_a_pipe(UAPI16_NAME_MAX, 0);

        check((size_t) snprintf(path, sizeof(path), "%s/failed-writes", tmp_path) < sizeof(path));
        fflush(NULL);
        pid = fork();
        check(pid >= 0);
        if (pid == 0) {
                int code = failed_write_in_namespace(path, getuid(), getgid());

                fflush(NULL);
                _exit(code);
        }
        check_eq(waitpid(pid, &status, 0), pid);
        check(WIFEXITED(status));
        if (WEXITSTATUS(status) == EXIT_SKIPPED)
                fprintf(stderr, "skipping a file system that is full: no user namespace that can mount here\n");
        else
                check_eq(WEXITSTATUS(status), EXIT_SUCCESS);
}

/*
 * uapi16_reader_next() and uapi16_reader_next_signature() take an object
 * as getline() takes its buffer: where `ret` points to an object of the
 * caller, that object is cleared and filled again, and nothing of what it
 * held is left. So one object serves a whole manifest, and after every
 * read it says what a new object of that record says.
 */
static void test_refilled_objects(void) {
        static const uapi16_uuid_t uuid = { .bytes = { 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 1, 2, 3, 4, 5, 6 } };
        static const char binary[] = { 0, (char) 0xfe, 'x' };
        static const char *const names[] = { "a", "b", "c", "d", "e", "f", "g", "h" };
        _cleanup_(closep) int written = scratch_file(), reused = -1, fresh = -1;
        _cleanup_(closep) int bare =
                manifest_file(ROOT FILE_OBJECT("bare") SIGNATURE_OBJECT("pkcs7") TRAILER);
        _cleanup_(closep) int windows =
                manifest_file(ROOT RS "{\"name\":\"a\",\"validSinceUSec\":10,\"validUntilUSec\":20}\n"
                              RS "{\"name\":\"b\",\"validity\":\"revoked\"}\n"
                              RS "{\"name\":\"c\"}\n" TRAILER);
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *root = make_root(FEATURES_OF_TREES);
        _cleanup_(uapi16_writer_freep) uapi16_writer *w = NULL;
        _cleanup_(uapi16_reader_freep) uapi16_reader *reusing = NULL, *renewing = NULL, *reader = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *a = make_hello("a");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *c = make_object("c");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *link = make_object("e");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *g = make_object("g");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *plain = make_object("b");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *kept = NULL, *full = make_object("full");
        _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *openpgp = NULL, *pkcs7 = NULL;
        _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *signature = NULL, *mine = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        _cleanup_(freep) char *text = NULL;
        const uapi16_file_object *first = NULL;
        const uapi16_signature_object *first_signature = NULL;
        uapi16_sha256_digest_t hash;
        uapi16_flags_t flags = FLAGS(77, 77);
        uint32_t mode = 77;
        uint64_t number = 77;
        uapi16_inode_token_t token = 77;
        size_t text_size, count = 77, size = 77;
        const char *name = NULL;
        const void *bytes = NULL;
        int r;

        /* A manifest of file objects with fields, each of them before one
         * with none: a regular file with all a regular file can have, a
         * device, a symbolic link and a file whose data is elsewhere. Two
         * signature objects follow, one with a key and data and one
         * without. */
        check_eq(uapi16_file_object_set_mode(a, 0444), 0);
        check_eq(uapi16_file_object_set_uid(a, 1), 0);
        check_eq(uapi16_file_object_set_gid(a, 2), 0);
        check_eq(uapi16_file_object_set_user_name(a, "user"), 0);
        check_eq(uapi16_file_object_set_group_name(a, "group"), 0);
        check_eq(uapi16_file_object_set_mtime_nsec(a, 3), 0);
        check_eq(uapi16_file_object_set_inode_token(a, 7), 0);
        check_eq(uapi16_file_object_add_user_xattr(a, "text", "a value", 7), 0);
        check_eq(uapi16_file_object_add_user_xattr(a, "binary", binary, sizeof(binary)), 0);
        check_eq(uapi16_file_object_set_read_only(a, UAPI16_READ_ONLY_YES), 0);
        check_eq(uapi16_file_object_set_inode_flags(a, FLAGS(INODE_FLAGS, NODUMP_FL | IMMUTABLE_FL)), 0);
        check_eq(uapi16_file_object_set_dos_attributes(a, FLAGS(DOS_ATTRIBUTES, DOS_HIDDEN)), 0);
        check_eq(set_literal(a, "hello", 5), 0);
        check_eq(uapi16_file_object_set_type(c, S_IFCHR), 0);
        check_eq(uapi16_file_object_set_mode(c, 0600), 0);
        check_eq(uapi16_file_object_set_major(c, 4), 0);
        check_eq(uapi16_file_object_set_minor(c, 5), 0);
        check_eq(uapi16_file_object_set_type(link, S_IFLNK), 0);
        check_eq(uapi16_file_object_set_symlink_target(link, "to/somewhere", 12), 0);
        check_eq(uapi16_file_object_set_size(g, 10), 0);
        check_eq(set_contents_file(g, "blobs/1", &e), 0);
        check_eq(uapi16_signature_object_new("openpgp", &openpgp), 0);
        check_eq(uapi16_signature_object_set_key(openpgp, "key", 3), 0);
        check_eq(uapi16_signature_object_set_data(openpgp, binary, sizeof(binary)), 0);
        check_eq(uapi16_signature_object_new("pkcs7", &pkcs7), 0);

        w = begin_records(root, written);
        for (size_t i = 0; i < ELEMENTSOF(names); i++) {
                const uapi16_file_object *with_fields[] = { a, c, link, g };

                if (i % 2 == 0) {
                        check_eq(uapi16_writer_write_file(w, with_fields[i / 2], &e), 0);
                        continue;
                }
                check_eq(uapi16_file_object_set_name(plain, names[i], &e), 0);
                check_eq(uapi16_writer_write_file(w, plain, &e), 0);
        }
        check_eq(uapi16_writer_write_signature(w, openpgp, &e), 0);
        check_eq(uapi16_writer_write_signature(w, pkcs7, &e), 0);
        check_eq(uapi16_writer_finish(w, &e), 0);
        w = uapi16_writer_free(w);
        text = read_all(written, &text_size);
        check_eq(strlen(text), text_size);
        reused = manifest_file(text);
        fresh = manifest_file(text);

        /* One object for the whole manifest, next to a new one for every
         * record: the object is the same one after every file object, and
         * says what the new one says, whatever the record before it had.
         * Every getter is called on it before it is filled again, so what
         * it handed out, strings and bytes, is gone with what it held. */
        reusing = open_reader(reused);
        renewing = open_reader(fresh);
        for (size_t i = 0;; i++) {
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *renewed = NULL;

                r = uapi16_reader_next(reusing, &kept, &e);
                check_eq(uapi16_reader_next(renewing, &renewed, &e), r);
                if (r != UAPI16_READ_FILE) {
                        check_eq(i, ELEMENTSOF(names));
                        break;
                }
                check(i < ELEMENTSOF(names));
                if (i == 0)
                        first = kept;
                check(kept && kept == first);
                check_str(name_of(kept), names[i]);
                check_same_object(kept, renewed);
                if (i == 0) {
                        /* The first one is not what the writer was given
                         * for nothing: it has its fields. */
                        check_str(user_name_of(kept), "user");
                        check_eq(uapi16_file_object_user_xattrs(kept, &count), 0);
                        check_eq(count, 2);
                        check_eq(read_only_of(kept), UAPI16_READ_ONLY_YES);
                        bytes = literal_of(kept, &size);
                        check_same(bytes, size, "hello", 5);
                }
                if (i % 2 == 0)
                        continue;
                /* A record without a field leaves the object without it.
                 * This manifest records every feature of a tree, so the
                 * reader fills in what the features say of a file that
                 * says nothing: it is not read-only, it has no extended
                 * attributes, and none of its flags is set. */
                check_eq(type_of(kept), S_IFREG);
                check_eq(uapi16_file_object_mode(kept, &mode), -ENODATA);
                check(!user_name_of(kept));
                check(!group_name_of(kept));
                check_eq(uapi16_file_object_size(kept, &number), -ENODATA);
                check_eq(uapi16_file_object_sha256(kept, &hash), -ENODATA);
                check_eq(uapi16_file_object_major(kept, &number), -ENODATA);
                check_eq(uapi16_file_object_inode_token(kept, &token), -ENODATA);
                check_eq(mode, 77);
                check_eq(number, 77);
                check_eq(token, 77);
                check_eq(uapi16_file_object_user_xattrs(kept, &count), 0);
                check_eq(count, 0);
                check_eq(user_xattr_of(kept, 0, &name, &bytes, &size), -EINVAL);
                check_eq(read_only_of(kept), UAPI16_READ_ONLY_NO);
                check_eq(uapi16_file_object_inode_flags(kept, &flags), 0);
                check_eq(flags.stated, INODE_FLAGS);
                check_eq(flags.set, 0);
                check_eq(uapi16_file_object_dos_attributes(kept, &flags), 0);
                check_eq(flags.stated, DOS_ATTRIBUTES);
                check_eq(flags.set, 0);
                check_eq(source_kind_of(kept), UAPI16_SOURCE_KIND_FILE);
                check(!literal_of(kept, &size));
                check_eq(size, 0);
                check_stated(kept, features_none());
        }
        check_eq(r, UAPI16_READ_SIGNATURES_BEGIN);
        check(kept == first);

        /* The same for the signature objects: one object for both, which
         * has the key and the data of the first, and neither once it holds
         * the second. */
        check_eq(uapi16_reader_next_signature(reusing, &signature, &e), UAPI16_READ_SIGNATURE);
        first_signature = signature;
        check_str(mechanism_of(signature), "openpgp");
        bytes = key_of(signature, &size);
        check_same(bytes, size, "key", 3);
        bytes = signature_data_of(signature, &size);
        check_same(bytes, size, binary, sizeof(binary));
        check_eq(uapi16_reader_next_signature(reusing, &signature, &e), UAPI16_READ_SIGNATURE);
        check(signature == first_signature);
        check_str(mechanism_of(signature), "pkcs7");
        size = 77;
        check(!key_of(signature, &size));
        check_eq(size, 0);
        size = 77;
        check(!signature_data_of(signature, &size));
        check_eq(size, 0);
        check_eq(uapi16_reader_next_signature(reusing, &signature, &e), UAPI16_READ_END);
        check(signature == first_signature);
        check_str(mechanism_of(signature), "pkcs7");

        /* An object the caller made itself is one to fill as well. This
         * one has every field a setter sets, and every string and all the
         * bytes it hands out were asked for. Filled from a record that has
         * a name and nothing else, in a manifest that records the default
         * features, it has the name of the record and nothing else. */
        unhex(SHA256_OF_HELLO, &hash);
        check_eq(uapi16_file_object_set_type(full, S_IFCHR), 0);
        check_eq(uapi16_file_object_set_mode(full, 0444), 0);
        check_eq(uapi16_file_object_set_uid(full, 1), 0);
        check_eq(uapi16_file_object_set_gid(full, 2), 0);
        check_eq(uapi16_file_object_set_user_name(full, "user"), 0);
        check_eq(uapi16_file_object_set_group_name(full, "group"), 0);
        check_eq(uapi16_file_object_set_mtime_nsec(full, 3), 0);
        check_eq(uapi16_file_object_set_size(full, 6), 0);
        check_eq(uapi16_file_object_set_sha256(full, &hash), 0);
        check_eq(uapi16_file_object_set_major(full, 4), 0);
        check_eq(uapi16_file_object_set_minor(full, 5), 0);
        check_eq(uapi16_file_object_set_inode_token(full, 6), 0);
        check_eq(uapi16_file_object_add_user_xattr(full, "text", "a value", 7), 0);
        check_eq(uapi16_file_object_add_user_xattr(full, "binary", binary, sizeof(binary)), 0);
        check_eq(uapi16_file_object_set_read_only(full, UAPI16_READ_ONLY_YES), 0);
        check_eq(uapi16_file_object_set_inode_flags(full, FLAGS(INODE_FLAGS, NODUMP_FL)), 0);
        check_eq(uapi16_file_object_set_dos_attributes(full, FLAGS(DOS_ATTRIBUTES, DOS_HIDDEN)), 0);
        check_eq(set_literal(full, "target", 6), 0);
        check_eq(uapi16_file_object_set_fs_label(full, "label"), 0);
        check_eq(uapi16_file_object_set_fs_uuid(full, &uuid), 0);
        check_eq(uapi16_file_object_set_fat_serial(full, &(uint32_t) { 7 }), 0);
        check_str(name_of(full), "full");
        check_str(user_name_of(full), "user");
        check_str(group_name_of(full), "group");
        check_str(fs_label_of(full), "label");
        check_eq(uapi16_file_object_user_xattrs(full, &count), 0);
        check_eq(count, 2);
        for (size_t i = 0; i < count; i++) {
                check_eq(user_xattr_of(full, i, &name, &bytes, &size), 0);
                check(name && bytes && size > 0);
        }
        bytes = literal_of(full, &size);
        check_same(bytes, size, "target", 6);
        check_eq(uapi16_file_object_sha256(full, &hash), 0);
        check(states(full, UAPI16_FEATURE_SHA256));
        first = full;
        reader = open_reader(bare);
        check_eq(uapi16_reader_next(reader, &full, &e), UAPI16_READ_FILE);
        check(full == first);
        check_bare_object(full, "bare");

        /* A signature object of the caller with a key and data, filled
         * from a record that has a mechanism alone. */
        check_eq(uapi16_signature_object_new("openpgp", &mine), 0);
        check_eq(uapi16_signature_object_set_key(mine, "mine", 4), 0);
        check_eq(uapi16_signature_object_set_data(mine, binary, sizeof(binary)), 0);
        check_str(mechanism_of(mine), "openpgp");
        check(key_of(mine, &size));
        check(signature_data_of(mine, &size));
        first_signature = mine;
        check_eq(uapi16_reader_next(reader, &full, &e), UAPI16_READ_SIGNATURES_BEGIN);
        check_eq(uapi16_reader_next_signature(reader, &mine, &e), UAPI16_READ_SIGNATURE);
        check(mine == first_signature);
        check_str(mechanism_of(mine), "pkcs7");
        size = 77;
        check(!key_of(mine, &size));
        check_eq(size, 0);
        size = 77;
        check(!signature_data_of(mine, &size));
        check_eq(size, 0);
        check_eq(uapi16_reader_next_signature(reader, &mine, &e), UAPI16_READ_END);
        reader = uapi16_reader_free(reader);

        /* When a file object may be used is a field no getter reads: it
         * shows in the check of it. A window is gone once the object holds
         * a record that is revoked, and both are once it holds one that
         * says nothing. */
        reader = open_reader(windows);
        check_eq(uapi16_reader_next(reader, &full, &e), UAPI16_READ_FILE);
        check(full == first);
        check_eq(uapi16_file_object_check_validity(full, 5, NULL), -EKEYEXPIRED);
        check_eq(uapi16_file_object_check_validity(full, 15, NULL), 0);
        check_eq(uapi16_file_object_check_validity(full, 25, NULL), -EKEYEXPIRED);
        check_eq(uapi16_reader_next(reader, &full, &e), UAPI16_READ_FILE);
        check(full == first);
        check_eq(uapi16_file_object_check_validity(full, 5, NULL), -EKEYREVOKED);
        check_eq(uapi16_file_object_check_validity(full, 15, NULL), -EKEYREVOKED);
        check_eq(uapi16_reader_next(reader, &full, &e), UAPI16_READ_FILE);
        check(full == first);
        check_bare_object(full, "c");
        check_eq(uapi16_file_object_check_validity(full, 5, NULL), 0);
        check_eq(uapi16_file_object_check_validity(full, 15, NULL), 0);
        check_eq(uapi16_file_object_check_validity(full, 25, NULL), 0);
        check_eq(uapi16_reader_next(reader, &full, &e), UAPI16_READ_END);
        check(full == first);
        check(!e);
}

/*
 * The object a read is given stays the caller's, whatever the read
 * returns. A read that reads no object leaves `*ret` exactly as it was, the
 * pointer and what the object holds: at the end of the file objects, at the
 * trailer, and where it fails. A NULL there stays NULL. A caller that
 * wants to keep an object sets its pointer to NULL before the next read,
 * and has two objects then.
 */
static void test_kept_objects(void) {
        _cleanup_(closep) int signed_fd = manifest_file(
                ROOT FILE_OBJECT("a") FILE_OBJECT("b") SIGNATURE_OBJECT("openpgp") TRAILER);
        _cleanup_(closep) int plain = manifest_file(ROOT FILE_OBJECT("a") TRAILER);
        _cleanup_(closep) int out_of_order = manifest_file(ROOT FILE_OBJECT("b") FILE_OBJECT("a") TRAILER);
        _cleanup_(closep) int late =
                manifest_file(ROOT FILE_OBJECT("a") SIGNATURE_OBJECT("openpgp") FILE_OBJECT("b") TRAILER);
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *file = NULL, *kept = NULL, *none = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *own = make_hello("own");
        _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *signature = NULL, *no_signature = NULL;
        _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *mine = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL, *held = NULL;
        const uapi16_file_object *was;
        const uapi16_signature_object *was_signature, *was_mine;
        const void *bytes;
        uint64_t number = 0;
        size_t size = 0;
        int r;

        check_eq(uapi16_file_object_new("a//b", &none, &held), -EINVAL);
        check(held && !none);
        check_eq(uapi16_signature_object_new("mine", &mine), 0);
        check_eq(uapi16_signature_object_set_key(mine, "key", 3), 0);

        /* A caller keeps an object by setting its pointer to NULL before
         * the next read: the read makes a new one, and both are there,
         * each with its record. */
        reader = open_reader(signed_fd);
        check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_FILE);
        check_str(name_of(file), "a");
        kept = file;
        file = NULL;
        check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_FILE);
        check(file && file != kept);
        check_str(name_of(kept), "a");
        check_str(name_of(file), "b");
        was = file;

        /* A read that is not valid leaves the object as it is: one whose
         * `reterr` points to something, and one for a signature object
         * while file objects come, which leaves the signature object of
         * the caller as it is. */
        check_eq(uapi16_reader_next(reader, &file, &held), -EINVAL);
        check(file == was);
        check_str(name_of(file), "b");
        was_signature = mine;
        check_misuse(uapi16_reader_next_signature(reader, &mine, &e), &e, EINVAL);
        check(mine == was_signature);
        check_str(mechanism_of(mine), "mine");
        bytes = key_of(mine, &size);
        check_same(bytes, size, "key", 3);
        check_misuse(uapi16_reader_next_signature(reader, &no_signature, &e), &e, EINVAL);
        check(!no_signature);

        /* The end of the file objects leaves it, and stores nothing where
         * there is no object. */
        check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_SIGNATURES_BEGIN);
        check(file == was);
        check_str(name_of(file), "b");

        /* A signature object, and the trailer, which leaves the signature
         * object and the file object as they are, whichever of the two
         * reads it and however often. */
        check_eq(uapi16_reader_next_signature(reader, &signature, &e), UAPI16_READ_SIGNATURE);
        check_str(mechanism_of(signature), "openpgp");
        was_signature = signature;
        check_eq(uapi16_reader_next_signature(reader, &signature, &held), -EINVAL);
        check(signature == was_signature);
        check_str(mechanism_of(signature), "openpgp");
        check_eq(uapi16_reader_next_signature(reader, &signature, &e), UAPI16_READ_END);
        check(signature == was_signature);
        check_str(mechanism_of(signature), "openpgp");
        check_eq(uapi16_reader_next_signature(reader, &no_signature, &e), UAPI16_READ_END);
        check(!no_signature);
        check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_END);
        check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_END);
        check(file == was);
        check_str(name_of(file), "b");
        check_eq(uapi16_reader_next(reader, &none, &e), UAPI16_READ_END);
        check(!none);
        check_str(name_of(kept), "a");
        reader = uapi16_reader_free(reader);

        /* At the end of a manifest without signature objects a caller
         * that asks for one is told that the manifest ended, and its
         * signature object stays as it is. So does an object the caller
         * made itself and that the end of the manifest is read into. */
        reader = open_reader(plain);
        check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_FILE);
        check(file == was);
        check_str(name_of(file), "a");
        was = own;
        check_eq(uapi16_reader_next(reader, &own, &e), UAPI16_READ_END);
        check(own == was);
        check_str(name_of(own), "own");
        check_eq(uapi16_file_object_size(own, &number), 0);
        check_eq(number, 5);
        was_mine = mine;
        check_eq(uapi16_reader_next_signature(reader, &mine, &e), UAPI16_READ_END);
        check(mine == was_mine);
        check_str(mechanism_of(mine), "mine");
        check_eq(uapi16_reader_next_signature(reader, &no_signature, &e), UAPI16_READ_END);
        check(!no_signature && !e);
        reader = uapi16_reader_free(reader);

        /* A read that fails for the manifest leaves the object with the
         * record it had, and so does every read after it, which the reader
         * takes no more of. */
        reader = open_reader(out_of_order);
        was = file;
        check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_FILE);
        check(file == was);
        check_str(name_of(file), "b");
        r = uapi16_reader_next(reader, &file, &e);
        check_refused(r, &e, "outOfOrder", "a", NULL);
        check(file == was);
        check_str(name_of(file), "b");
        check_read_ended(uapi16_reader_next(reader, &file, &e), &e, 2, "a", SAID_OUT_OF_ORDER);
        check(file == was);
        check_str(name_of(file), "b");
        check_eq(uapi16_reader_next(reader, &none, NULL), -ESTALE);
        check(!none);
        check_read_ended(uapi16_reader_next_signature(reader, &mine, &e), &e, 2, "a", SAID_OUT_OF_ORDER);
        check_str(mechanism_of(mine), "mine");
        reader = uapi16_reader_free(reader);

        /* The same for a signature object: a file object after it fails
         * the read, which leaves the one of the caller as it was. */
        reader = open_reader(late);
        check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_FILE);
        check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_SIGNATURES_BEGIN);
        check_eq(uapi16_reader_next_signature(reader, &signature, &e), UAPI16_READ_SIGNATURE);
        check(signature == was_signature);
        r = uapi16_reader_next_signature(reader, &signature, &e);
        check_refused(r, &e, "fileAfterSignature", NULL, NULL);
        check(signature == was_signature);
        check_str(mechanism_of(signature), "openpgp");
        check_read_ended(uapi16_reader_next_signature(reader, &signature, &e), &e,
                         RECORD_AFTER_SIGNATURE, NULL, SAID_FILE_AFTER_SIGNATURE);
        check(signature == was_signature);
        check_eq(uapi16_reader_next_signature(reader, &no_signature, NULL), -ESTALE);
        check(!no_signature);

        /* Every object here is the caller's still, and is freed once: the
         * two file objects of the first manifest, the one the caller made,
         * and the signature objects. */
        check(file == was && file != kept);
        file = uapi16_file_object_free(file);
        kept = uapi16_file_object_free(kept);
        check(!file && !kept && !e);
}

/*
 * uapi16_error_record_number() stores the number of the record of a manifest
 * that an error is about, counting from 0, which is the record of the root.
 * For a reader that is the record that failed, and for a writer of records the
 * number the record it refused would have had. An error about no record
 * has none, as those of the adds of a manifest writer have, and the call
 * fails with -ENODATA. It needs an error and a pointer, and stores nothing
 * where it fails. A signature object that a manifest writer refuses is
 * about the record it would have been, see test_signing_writer().
 */
static void test_error_records(void) {
        _cleanup_(closep) int written = scratch_file(), listed = scratch_file();
        _cleanup_(closep) int no_manifest =
                manifest_file(RS "{\"mediaType\":\"application/x-other\"}\n" TRAILER);
        _cleanup_(closep) int sized_root = manifest_file(
                RS "{\"mediaType\":\"application/vnd.uapi.16.manifest\",\"size\":1}\n" TRAILER);
        _cleanup_(closep) int out_of_order =
                manifest_file(ROOT FILE_OBJECT("b") FILE_OBJECT("c") FILE_OBJECT("a") TRAILER);
        _cleanup_(closep) int cut = manifest_file(ROOT FILE_OBJECT("a"));
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL, *none = NULL;
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_writer_freep) uapi16_writer *records = NULL;
        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *w = NULL;
        _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *report = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *file = NULL, *no_object = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *root = make_object("");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *given = make_object("b");
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        uint64_t record = 77;
        int r;

        /* The root is record 0: an error about a first record that is no
         * root of a manifest, and one about a root with a field that only
         * another file object has. */
        check_eq(uapi16_reader_open(no_manifest, &none, &e), 0);
        check_eq(read_first(none, &e), -EBADMSG);
        none = uapi16_reader_free(none);
        check(e);
        check_eq(uapi16_error_record_number(e, &record), 0);
        check_eq(record, 0);
        e = uapi16_error_free(e);
        check_eq(uapi16_reader_open(sized_root, &none, &e), 0);
        check_eq(read_first(none, &e), -EBADMSG);
        none = uapi16_reader_free(none);
        record = 77;
        check_eq(uapi16_error_record_number(e, &record), 0);
        check_eq(record, 0);
        check_str(uapi16_error_field(e), "size");
        e = uapi16_error_free(e);

        /* A later record: the third file object of a manifest, which is
         * out of order, is record 3. A call without a pointer for the number
         * is not valid. */
        reader = open_reader(out_of_order);
        check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_FILE);
        check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_FILE);
        check_eq(uapi16_reader_next(reader, &file, &e), -EBADMSG);
        check_str(problem_name(e), "outOfOrder");
        record = 77;
        check_eq(uapi16_error_record_number(e, &record), 0);
        check_eq(record, 3);
        check_eq(uapi16_error_record_number(e, NULL), -EINVAL);
        e = uapi16_error_free(e);
        reader = uapi16_reader_free(reader);

        /* An error about no record has none: one about a manifest as a
         * whole, which ends without its trailer, and one about a call. The
         * number of before is where it was. */
        reader = open_reader(cut);
        check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_FILE);
        check_eq(uapi16_reader_next(reader, &file, &e), -EBADMSG);
        check_str(problem_name(e), "noTrailer");
        record = 77;
        check_eq(uapi16_error_record_number(e, &record), -ENODATA);
        check_eq(record, 77);
        check_eq(uapi16_error_record_number(e, NULL), -EINVAL);
        e = uapi16_error_free(e);
        check_eq(uapi16_file_object_new("a//b", &no_object, &e), -EINVAL);
        check(e && !no_object);
        check_eq(uapi16_error_record_number(e, &record), -ENODATA);
        check_eq(record, 77);
        e = uapi16_error_free(e);

        /* A writer of records names the record it refuses by the number
         * the record would have had. For the root that is 0, whichever rule
         * refuses it: a field that only another file object has, and a
         * field of a feature the manifest does not record. Nothing is
         * written, and no writer is made. */
        check_eq(set_root_features(root, FEATURES(UAPI16_FEATURE_MODE)), 0);
        check_eq(uapi16_file_object_set_size(root, 1), 0);
        r = new_and_begin(written, root, NULL, NULL, &records, &e);
        check_record(e, 0);
        check_refused(r, &e, "fieldNotPermitted", "", "size");
        check_eq(retain_features(root, features_none()), 0);
        check_eq(uapi16_file_object_set_fs_label(root, "label"), 0);
        r = new_and_begin(written, root, NULL, NULL, &records, &e);
        check_record(e, 0);
        check_refused(r, &e, "unlistedFeature", "", "fsLabel");
        check(!records);
        check_eq(size_of(written), 0);

        /* A file object that is refused would have been the next record,
         * whichever rule refuses it: one that is out of order, and one
         * with a field that only the root has. The writer is as it was, so
         * the next one that is refused has that number as well. */
        check_eq(retain_features(root, features_none()), 0);
        check_eq(new_and_begin(written, root, NULL, NULL, &records, &e), 0);
        check_eq(uapi16_writer_write_file(records, given, &e), 0);
        check_eq(uapi16_file_object_set_name(given, "a", &e), 0);
        r = uapi16_writer_write_file(records, given, &e);
        check_record(e, 2);
        check_refused(r, &e, "outOfOrder", "a", NULL);
        check_eq(uapi16_file_object_set_name(given, "c", &e), 0);
        check_eq(uapi16_file_object_set_fs_label(given, "label"), 0);
        r = uapi16_writer_write_file(records, given, &e);
        check_record(e, 2);
        check_refused(r, &e, "fieldNotPermitted", "c", "fsLabel");
        check_eq(retain_features(given, features_none()), 0);
        check_eq(uapi16_writer_write_file(records, given, &e), 0);
        check_eq(uapi16_file_object_set_fs_label(given, "label"), 0);
        r = uapi16_writer_write_file(records, given, &e);
        check_record(e, 3);
        check_refused(r, &e, "fieldNotPermitted", "c", "fsLabel");
        check_eq(uapi16_writer_finish(records, &e), 0);

        /* An error of the adds of a manifest writer is about no record: it
         * has no records before it finishes, and writes them in its own
         * order. That holds for an object it refuses, for a root it
         * refuses, and for two files of one name that it finds when it
         * finishes. */
        check_eq(set_features(o, FEATURES(DEFAULT_FEATURES)), 0);
        check_eq(uapi16_manifest_writer_open(o, listed, &w, &e), 0);
        r = uapi16_manifest_writer_add_object(w, given, &e);
        check_eq(uapi16_error_record_number(e, &record), -ENODATA);
        check_refused(r, &e, "fieldNotPermitted", "c", "fsLabel");
        check_eq(retain_features(root, features_none()), 0);
        check_eq(uapi16_file_object_set_size(root, 1), 0);
        r = uapi16_manifest_writer_add_object(w, root, &e);
        check_eq(uapi16_error_record_number(e, &record), -ENODATA);
        check_refused(r, &e, "fieldNotPermitted", "", "size");
        check_eq(retain_features(given, features_none()), 0);
        check_eq(uapi16_file_object_set_size(given, 1), 0);
        check_eq(uapi16_manifest_writer_add_object(w, given, &e), 0);
        check_eq(uapi16_file_object_set_size(given, 2), 0);
        check_eq(uapi16_manifest_writer_add_object(w, given, &e), 0);
        r = uapi16_manifest_writer_finish(w, &report, &e);
        check_error(r, e, UAPI16_ERROR_DUPLICATE, EEXIST, "c", 0);
        e = uapi16_error_free(e);
        check_eq(record, 77);

        /* No error is none to ask. */
        check_eq(uapi16_error_record_number(NULL, &record), -EINVAL);
        check_eq(uapi16_error_record_number(NULL, NULL), -EINVAL);
        check_eq(record, 77);
}

/*
 * A signature object: its mechanism, what identifies its key and its
 * data, each of which it has, has as no bytes at all, or does not have. A
 * writer of records writes it, and a reader hands it out as it was.
 */
static void test_signatures(void) {
        static const char binary[] = { 0, 'k', (char) 0xff, 0 };
        _cleanup_(closep) int written = scratch_file();
        _cleanup_(uapi16_writer_freep) uapi16_writer *w = NULL;
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *s = NULL, *none = NULL, *got = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *file = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        char key[] = "a key", mechanism[] = "openpgp";
        const char *name;
        const void *bytes;
        size_t size = 77;

        /* A new one has its mechanism, of which it keeps a copy, and
         * neither a key nor data. */
        check_eq(uapi16_signature_object_new(mechanism, &s), 0);
        check(s);
        mechanism[0] = 'O';
        check_eq(uapi16_signature_object_mechanism(s, &name), 0);
        check_str(name, "openpgp");
        bytes = NULL;
        check_eq(uapi16_signature_object_key(s, &bytes, &size), -ENODATA);
        check_eq(uapi16_signature_object_data(s, &bytes, &size), -ENODATA);
        check(!bytes && size == 77);

        /* It needs a mechanism, and a pointer to be stored in. */
        check_eq(uapi16_signature_object_new(NULL, &none), -EINVAL);
        check_eq(uapi16_signature_object_new("openpgp", NULL), -EINVAL);
        check(!none);

        /* The mechanism goes back to its setter, which keeps a copy, also
         * of the string the object handed out, which it frees. NULL is no
         * mechanism, which every signature object has, and neither is a
         * string that is not UTF-8. A call that fails changes nothing. */
        mechanism[0] = 'p';
        check_eq(uapi16_signature_object_set_mechanism(s, mechanism), 0);
        mechanism[0] = 'o';
        name = mechanism_of(s);
        check_str(name, "ppenpgp");
        check_eq(uapi16_signature_object_set_mechanism(s, name), 0);
        name = mechanism_of(s);
        check_str(name, "ppenpgp");
        check_eq(uapi16_signature_object_set_mechanism(s, NULL), -EINVAL);
        check_eq(uapi16_signature_object_set_mechanism(s, "\xff"), -EINVAL);
        check_eq(uapi16_signature_object_set_mechanism(NULL, "pkcs7"), -EINVAL);
        check_str(name, "ppenpgp");
        check_eq(uapi16_signature_object_set_mechanism(s, mechanism), 0);
        name = mechanism_of(s);
        check_str(name, "openpgp");

        /* The key and the data are bytes, of which it keeps a copy. */
        check_eq(uapi16_signature_object_set_key(s, key, strlen(key)), 0);
        key[0] = 'A';
        bytes = key_of(s, &size);
        check_same(bytes, size, "a key", 5);
        check(!signature_data_of(s, NULL));
        check_eq(uapi16_signature_object_set_data(s, binary, sizeof(binary)), 0);
        bytes = signature_data_of(s, &size);
        check_same(bytes, size, binary, sizeof(binary));
        bytes = key_of(s, &size);
        check_same(bytes, size, "a key", 5);
        check_str(name, "openpgp");

        /* Bytes of a size of 0 are a key, and data, that is there and
         * empty. The pointer is not looked at. */
        check_eq(uapi16_signature_object_set_key(s, unreadable(), 0), 0);
        size = 77;
        check(key_of(s, &size));
        check_eq(size, 0);
        check_eq(uapi16_signature_object_set_data(s, "", 0), 0);
        size = 77;
        check(signature_data_of(s, &size));
        check_eq(size, 0);

        /* NULL takes them away, whatever the size. */
        check_eq(uapi16_signature_object_set_key(s, NULL, 0), 0);
        check(!key_of(s, NULL));
        check_eq(uapi16_signature_object_set_data(s, NULL, 5), 0);
        check(!signature_data_of(s, NULL));

        /* No object is none to set anything on, and has nothing. What a
         * getter gets needs a pointer to be stored in, and a call that is
         * not valid stores nothing. */
        check_eq(uapi16_signature_object_set_key(NULL, "k", 1), -EINVAL);
        check_eq(uapi16_signature_object_set_data(NULL, "d", 1), -EINVAL);
        name = NULL;
        bytes = NULL;
        size = 77;
        check_eq(uapi16_signature_object_mechanism(NULL, &name), -EINVAL);
        check_eq(uapi16_signature_object_key(NULL, &bytes, &size), -EINVAL);
        check_eq(uapi16_signature_object_data(NULL, &bytes, &size), -EINVAL);
        check_eq(uapi16_signature_object_mechanism(s, NULL), -EINVAL);
        check_eq(uapi16_signature_object_key(s, NULL, &size), -EINVAL);
        check_eq(uapi16_signature_object_key(s, &bytes, NULL), -EINVAL);
        check_eq(uapi16_signature_object_data(s, NULL, &size), -EINVAL);
        check_eq(uapi16_signature_object_data(s, &bytes, NULL), -EINVAL);
        check(!name && !bytes && size == 77);

        /* Written and read back: one with a key and data, one with a key
         * that is empty and no data, and one with neither. */
        w = begin_records(NULL, written);
        check_eq(uapi16_signature_object_set_key(s, binary, sizeof(binary)), 0);
        check_eq(uapi16_signature_object_set_data(s, "data", 4), 0);
        check_eq(uapi16_writer_write_signature(w, s, &e), 0);
        check_eq(uapi16_signature_object_set_key(s, "", 0), 0);
        check_eq(uapi16_signature_object_set_data(s, NULL, 0), 0);
        check_eq(uapi16_writer_write_signature(w, s, &e), 0);
        s = uapi16_signature_object_free(s);
        check(!s);
        check_eq(uapi16_signature_object_new("pkcs7", &s), 0);
        check_eq(uapi16_writer_write_signature(w, s, &e), 0);
        check_eq(uapi16_writer_finish(w, &e), 0);
        w = uapi16_writer_free(w);

        reader = open_reader(written);
        check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_SIGNATURES_BEGIN);
        check_eq(uapi16_reader_next_signature(reader, &got, &e), UAPI16_READ_SIGNATURE);
        check_str(mechanism_of(got), "openpgp");
        bytes = key_of(got, &size);
        check_same(bytes, size, binary, sizeof(binary));
        bytes = signature_data_of(got, &size);
        check_same(bytes, size, "data", 4);
        got = uapi16_signature_object_free(got);
        check_eq(uapi16_reader_next_signature(reader, &got, &e), UAPI16_READ_SIGNATURE);
        check_str(mechanism_of(got), "openpgp");
        size = 77;
        check(key_of(got, &size));
        check_eq(size, 0);
        check(!signature_data_of(got, &size));
        got = uapi16_signature_object_free(got);
        check_eq(uapi16_reader_next_signature(reader, &got, &e), UAPI16_READ_SIGNATURE);
        check_str(mechanism_of(got), "pkcs7");
        check(!key_of(got, &size));
        check(!signature_data_of(got, &size));
        /* What a reader handed out is the caller's, to change and to
         * free. */
        check_eq(uapi16_signature_object_set_key(got, "mine", 4), 0);
        bytes = key_of(got, &size);
        check_same(bytes, size, "mine", 4);
        got = uapi16_signature_object_free(got);
        check_eq(uapi16_reader_next_signature(reader, &got, &e), UAPI16_READ_END);
        check(!e);

        /* Freeing returns NULL, and takes NULL. */
        check(!uapi16_signature_object_free(NULL));
}

/* A file without a name that holds the manifest of a root with `n`
 * signature objects, of the mechanisms pkcs7, openpgp and x-other in
 * turn. */
static int with_signatures(size_t n) {
        static const char *const mechanisms[] = { "pkcs7", "openpgp", "x-other" };
        _cleanup_(freep) char *text = NULL;
        size_t size = 0;
        FILE *f = open_memstream(&text, &size);

        check(f);
        check(fputs(ROOT_WITHOUT_ORDER, f) >= 0);
        for (size_t i = 0; i < n; i++)
                check(fprintf(f, RS "{\"mechanism\":\"%s\",\"mediaType\":\"" UAPI16_SIGNATURE_MEDIA_TYPE "\"}\n",
                              mechanisms[i % ELEMENTSOF(mechanisms)]) > 0);
        check(fputs(TRAILER, f) >= 0);
        check_eq(fclose(f), 0);
        return manifest_file(text);
}

/* Reads the manifest in `fd` with a reader that takes `max` signature
 * objects at most, or the default number where `set` is false, and
 * returns what the read after its signature objects returned, with its
 * error in `e`. How many signature objects the reader handed out goes to
 * `ret_count`. */
static int read_signatures(int fd, bool set, uint64_t max, size_t *ret_count, uapi16_error **e) {
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *s = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *o = NULL;
        int r;

        check_eq(lseek(fd, 0, SEEK_SET), 0);
        check_eq(uapi16_reader_open(fd, &reader, NULL), 0);
        if (set)
                check_eq(uapi16_reader_set_max_signatures(reader, max), 0);
        *ret_count = 0;
        check_eq(uapi16_reader_next(reader, &o, e), UAPI16_READ_ROOT);
        while ((r = uapi16_reader_next(reader, &o, e)) == UAPI16_READ_FILE)
                ;
        if (r == UAPI16_READ_SIGNATURES_BEGIN)
                while ((r = uapi16_reader_next_signature(reader, &s, e)) == UAPI16_READ_SIGNATURE)
                        ++*ret_count;
        if (r < 0) {
                /* The reader is ended, and never says -EAGAIN. */
                check_eq(uapi16_reader_next(reader, &o, NULL), -ESTALE);
                check_eq(uapi16_reader_next_signature(reader, &s, NULL), -ESTALE);
        }
        return r;
}

/* A reader takes 16 signature objects unless it is told otherwise, before
 * its first read, of any mechanism, and the read of one more fails with
 * UAPI16_ERROR_TOO_MANY_SIGNATURES about its record, which ends the reader.
 * The writers write as many, refuse one more about the record it would
 * have been, and go on as if they had not been given it. */
static void test_too_many_signatures(void) {
        _cleanup_(closep) int none = with_signatures(0), one = with_signatures(1), sixteen = with_signatures(16),
                              seventeen = with_signatures(17), forty = with_signatures(40), written = scratch_file();
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *sorting = NULL;
        _cleanup_(uapi16_writer_freep) uapi16_writer *w = NULL;
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *pkcs7 = NULL, *openpgp = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *a = make_object("a"), *nothing = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        size_t count = 77, fed = 0;
        int r;

        check_eq(read_signatures(sixteen, false, 0, &count, &e), UAPI16_READ_END);
        check(count == 16 && !e);
        r = read_signatures(seventeen, false, 0, &count, &e);
        check_error(r, e, UAPI16_ERROR_TOO_MANY_SIGNATURES, E2BIG, NULL, CHECK_RECORD);
        check_record(e, 17);
        check_str(uapi16_error_message(e), "manifest record 17: the reader takes no more signature objects than 16");
        check_eq(count, 16);
        e = uapi16_error_free(e);
        /* 1, 0 and UINT64_MAX. */
        check_eq(read_signatures(one, true, 1, &count, &e), UAPI16_READ_END);
        check(count == 1 && !e);
        r = read_signatures(one, true, 0, &count, &e);
        check_error(r, e, UAPI16_ERROR_TOO_MANY_SIGNATURES, E2BIG, NULL, CHECK_RECORD);
        check_record(e, 1);
        check_eq(count, 0);
        e = uapi16_error_free(e);
        check_eq(read_signatures(none, true, 0, &count, &e), UAPI16_READ_END);
        check_eq(read_signatures(forty, true, UINT64_MAX, &count, &e), UAPI16_READ_END);
        check(count == 40 && !e);
        r = read_signatures(forty, true, 39, &count, &e);
        check_error(r, e, UAPI16_ERROR_TOO_MANY_SIGNATURES, E2BIG, NULL, CHECK_RECORD);
        check_record(e, 40);
        e = uapi16_error_free(e);

        /* A reader is configured before its first read, whatever that
         * returned, -EAGAIN as well. A read that is not valid reads
         * nothing, and neither does a feed. */
        check_eq(uapi16_reader_set_max_signatures(NULL, 1), -EINVAL);
        check_eq(lseek(sixteen, 0, SEEK_SET), 0);
        check_eq(uapi16_reader_open(sixteen, &reader, NULL), 0);
        check_eq(uapi16_reader_set_max_signatures(reader, 1), 0);
        check_eq(uapi16_reader_set_max_signatures(reader, 1), 0);
        check_misuse(uapi16_reader_next(reader, NULL, &e), &e, EINVAL);
        check_eq(uapi16_reader_set_max_signatures(reader, 2), 0);
        check_eq(uapi16_reader_next(reader, &nothing, NULL), UAPI16_READ_ROOT);
        check_eq(uapi16_reader_set_max_signatures(reader, 16), -EINVAL);
        check_eq(uapi16_reader_next(reader, &nothing, NULL), UAPI16_READ_SIGNATURES_BEGIN);
        check_eq(uapi16_reader_next(reader, &nothing, NULL), -E2BIG);
        check_eq(uapi16_reader_set_max_signatures(reader, 16), -EINVAL);
        reader = uapi16_reader_free(reader);
        check_eq(uapi16_reader_new(&reader), 0);
        check_eq(uapi16_reader_feed(reader, RS, 1, &fed, NULL), 0);
        check_eq(fed, 1);
        check_eq(uapi16_reader_set_max_signatures(reader, 1), 0);
        check_eq(uapi16_reader_next(reader, &nothing, NULL), -EAGAIN);
        check_eq(uapi16_reader_set_max_signatures(reader, 2), -EINVAL);
        check(!nothing);

        /* A writer of records refuses the one past the most about the
         * record it would have been, and goes on: a file object can still
         * follow it. */
        check_eq(uapi16_signature_object_new("pkcs7", &pkcs7), 0);
        check_eq(uapi16_signature_object_new("openpgp", &openpgp), 0);
        check_eq(uapi16_writer_set_max_signatures(NULL, 1), -EINVAL);
        w = begin_records(NULL, written);
        check_eq(uapi16_writer_set_max_signatures(w, 0), 0);
        r = uapi16_writer_write_signature(w, pkcs7, &e);
        check_error(r, e, UAPI16_ERROR_TOO_MANY_SIGNATURES, E2BIG, NULL, CHECK_RECORD);
        check_record(e, 1);
        check_str(uapi16_error_message(e), "manifest record 1: the writer writes no more signature objects than 0");
        e = uapi16_error_free(e);
        check_eq(uapi16_writer_write_file(w, a, NULL), 0);
        check_eq(uapi16_writer_set_max_signatures(w, 1), 0);
        check_eq(uapi16_writer_write_signature(w, pkcs7, NULL), 0);
        r = uapi16_writer_write_signature(w, openpgp, &e);
        check_error(r, e, UAPI16_ERROR_TOO_MANY_SIGNATURES, E2BIG, NULL, CHECK_RECORD);
        check_record(e, 3);
        e = uapi16_error_free(e);
        check_eq(uapi16_writer_set_max_signatures(w, 2), -EINVAL);
        check_eq(uapi16_writer_finish(w, NULL), 0);
        check_eq(uapi16_writer_set_max_signatures(w, 2), -ESTALE);
        w = uapi16_writer_free(w);
        check_eq(read_signatures(written, false, 0, &count, &e), UAPI16_READ_END);
        check_eq(count, 1);

        /* A manifest writer takes how many before its signed part and
         * after it. The same signature object again is not added and
         * doesn't count. */
        check_eq(uapi16_manifest_writer_set_max_signatures(NULL, 1), -EINVAL);
        for (int before = 0; before < 2; before++) {
                sorting = open_writer(o);
                if (before)
                        check_eq(uapi16_manifest_writer_set_max_signatures(sorting, 1), 0);
                check_eq(uapi16_manifest_writer_finish_signed_part(sorting, NULL, NULL), 0);
                if (!before)
                        check_eq(uapi16_manifest_writer_set_max_signatures(sorting, 1), 0);
                check_eq(uapi16_manifest_writer_add_signature(sorting, pkcs7, NULL), 0);
                check_eq(uapi16_manifest_writer_add_signature(sorting, pkcs7, NULL), 0);
                r = uapi16_manifest_writer_add_signature(sorting, openpgp, &e);
                check_error(r, e, UAPI16_ERROR_TOO_MANY_SIGNATURES, E2BIG, NULL, CHECK_RECORD);
                check_record(e, 2);
                e = uapi16_error_free(e);
                check_eq(uapi16_manifest_writer_set_max_signatures(sorting, 2), -EINVAL);
                check_eq(uapi16_manifest_writer_finish(sorting, NULL, NULL), 0);
                check_eq(uapi16_manifest_writer_set_max_signatures(sorting, 2), -ESTALE);
                sorting = uapi16_manifest_writer_free(sorting);
        }
}

/* A signature object of pkcs7 whose data is "good", which judge_verify()
 * judges UAPI16_VERDICT_VERIFIED. */
#define GOOD_SIGNATURE RS "{\"data\":\"Z29vZA==\",\"mechanism\":\"pkcs7\",\"mediaType\":\"" UAPI16_SIGNATURE_MEDIA_TYPE "\"}\n"

/* The verifier of a caller in C: its callbacks with its mechanisms and its
 * userdata, set once, before the first read, whose ops are read by their
 * size, as copy_struct_from_user() reads a struct, and whose mechanisms are
 * copied. The read that reaches the trailer returns UAPI16_READ_END only
 * where a signature object of its mechanisms got UAPI16_VERDICT_VERIFIED,
 * which no return 0, 1 or true says by accident, also where the signature
 * objects are passed over, and fails with UAPI16_ERROR_UNSIGNED, before
 * UAPI16_ERROR_NOT_VERIFIED, otherwise, which ends the reader. The verifier
 * judges each signature object of its mechanisms as the call that consumes
 * it runs, in the order of the manifest, until the end is decided. One
 * that fails fails that call, and ends the reader. */
static void test_verifiers(void) {
        static const char *const pkcs7[] = { "pkcs7" }, *const both[] = { "pkcs7", "openpgp" };
        static const char *const twice[] = { "pkcs7", "pkcs7" }, *const null_one[] = { NULL };
        static const char *const noncharacter[] = { "pkcs7\xef\xbf\xbe" }, *const not_utf8[] = { "pkcs\xff" };
        static const char *const empty[] = {
                SIGNED_PART GOOD_SIGNATURE RS TRAILER,
                SIGNED_PART GOOD_SIGNATURE RS "\n" TRAILER,
        };
        _cleanup_(closep) int verified = signed_by((const char *const[]) {
                "pkcs7:bad", "x-other:good", "pkcs7:declined", "pkcs7:good", "pkcs7:good", NULL });
        _cleanup_(closep) int refused = signed_by((const char *const[]) {
                "pkcs7:bad", "pkcs7:declined", "openpgp:bad", NULL });
        _cleanup_(closep) int others = signed_by((const char *const[]) { "x-other:good", NULL });
        _cleanup_(closep) int each = signed_by((const char *const[]) {
                "openpgp:good", "pkcs7:bad", "pkcs7:good", "openpgp:good", NULL });
        _cleanup_(closep) int one_good = signed_by((const char *const[]) { "pkcs7:good", NULL });
        _cleanup_(closep) int one_bad = signed_by((const char *const[]) { "pkcs7:good", "openpgp:bad", NULL });
        _cleanup_(closep) int stored = signed_by((const char *const[]) {
                "pkcs7:nothing", "pkcs7:one", "pkcs7:true", NULL });
        _cleanup_(closep) int positive = signed_by((const char *const[]) { "pkcs7:nothing", "pkcs7:positive", NULL });
        _cleanup_(closep) int four = signed_by((const char *const[]) {
                "pkcs7:good:3", "pkcs7:bad:1", "pkcs7:good:9", "pkcs7:good:1", "pkcs7:good:3", "pkcs7:good:4",
                "pkcs7:good:2", "pkcs7:good:2", NULL });
        _cleanup_(closep) int three = signed_by((const char *const[]) {
                "pkcs7:good:1", "pkcs7:bad:2", "pkcs7:good:2", "pkcs7:good:4", NULL });
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL, *second = NULL;
        _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *s = NULL, *mine = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *o = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        _cleanup_(freep) char *manifest = NULL;
        const uapi16_signature_object *kept;
        struct {
                uapi16_verifier_ops_t ops;
                void *later;
        } later = { .ops = judge_ops };
        uapi16_verifier_ops_t without_part = judge_ops, without_verify = judge_ops;
        struct judge j = { 0 }, k = { 0 };
        struct piece_log log = { 0 };
        char **copies;
        size_t size = 0, fed = 0;
        int r;

        without_part.signed_part = NULL;
        without_verify.verify = NULL;

        /* Its ops: below the size of the first struct, and NULL, fail. A
         * larger struct of a later header is fine where it sets no field
         * this library doesn't know, and fails with -E2BIG otherwise, after
         * a list that is NULL, and sets nothing. */
        check_eq(uapi16_reader_set_verifier(NULL, pkcs7, 1, &judge_ops, sizeof(judge_ops), &j), -EINVAL);
        check_eq(uapi16_reader_open(one_good, &reader, NULL), 0);
        check_eq(uapi16_reader_set_verifier(reader, pkcs7, 1, &judge_ops, 0, &j), -EINVAL);
        check_eq(uapi16_reader_set_verifier(reader, pkcs7, 1, &judge_ops, sizeof(void *), &j), -EINVAL);
        check_eq(uapi16_reader_set_verifier(reader, pkcs7, 1, &judge_ops, sizeof(judge_ops) - 1, &j), -EINVAL);
        check_eq(uapi16_reader_set_verifier(reader, pkcs7, 1, NULL, sizeof(judge_ops), &j), -EINVAL);
        later.later = &later;
        check_eq(uapi16_reader_set_verifier(reader, NULL, 1, &later.ops, sizeof(later), &j), -EINVAL);
        check_eq(uapi16_reader_set_verifier(reader, pkcs7, 1, &later.ops, sizeof(later), &j), -E2BIG);
        later.later = NULL;
        check_eq(uapi16_reader_set_verifier(reader, pkcs7, 1, &later.ops, sizeof(later), &j), 0);
        /* One verifier, also with the same arguments. */
        check_eq(uapi16_reader_set_verifier(reader, pkcs7, 1, &later.ops, sizeof(later), &j), -EINVAL);
        check_eq(uapi16_reader_set_verifier(reader, pkcs7, 1, &judge_ops, sizeof(judge_ops), &j), -EINVAL);
        check_eq(uapi16_reader_next(reader, &o, NULL), UAPI16_READ_ROOT);
        reader = uapi16_reader_free(reader);

        /* Its mechanisms, and the callbacks a reader needs. */
        j = (struct judge) { 0 };
        check_eq(lseek(one_good, 0, SEEK_SET), 0);
        check_eq(uapi16_reader_open(one_good, &reader, NULL), 0);
        check_eq(uapi16_reader_set_verifier(reader, pkcs7, 0, &judge_ops, sizeof(judge_ops), &j), -EINVAL);
        check_eq(uapi16_reader_set_verifier(reader, null_one, 1, &judge_ops, sizeof(judge_ops), &j), -EINVAL);
        check_eq(uapi16_reader_set_verifier(reader, not_utf8, 1, &judge_ops, sizeof(judge_ops), &j), -EINVAL);
        check_eq(uapi16_reader_set_verifier(reader, noncharacter, 1, &judge_ops, sizeof(judge_ops), &j), -EINVAL);
        check_eq(uapi16_reader_set_verifier(reader, pkcs7, 1, &without_part, sizeof(judge_ops), &j), -EINVAL);
        check_eq(uapi16_reader_set_verifier(reader, pkcs7, 1, &without_verify, sizeof(judge_ops), &j), -EINVAL);
        /* The call copies the list and its strings, which the caller can
         * free once it returned. */
        copies = calloc(2, sizeof(*copies));
        check(copies);
        copies[0] = strdup("pkcs7");
        copies[1] = strdup("pkcs7");
        check(copies[0] && copies[1]);
        check_eq(uapi16_reader_set_verifier(reader, (const char *const *) copies, 2, &judge_ops, sizeof(judge_ops),
                                            &j),
                 0);
        free(copies[0]);
        free(copies[1]);
        free(copies);
        /* The flags, of which a later library may have more. */
        check_eq(uapi16_reader_set_verify_flags(NULL, 0), -EINVAL);
        check_eq(uapi16_reader_set_verify_flags(reader, UINT64_C(1) << 1), -EOPNOTSUPP);
        check_eq(uapi16_reader_set_verify_flags(reader, UAPI16_VERIFY_EVERY_MECHANISM), 0);
        check_eq(uapi16_reader_next(reader, &o, NULL), UAPI16_READ_ROOT);
        check_eq(uapi16_reader_set_verify_flags(reader, UAPI16_VERIFY_NONE), -EINVAL);
        check_eq(uapi16_reader_next(reader, &o, NULL), UAPI16_READ_FILE);
        check_eq(uapi16_reader_next(reader, &o, NULL), UAPI16_READ_SIGNATURES_BEGIN);
        /* A mechanism that came twice counts once, also where each needs a
         * signature object of its own. */
        check_eq(uapi16_reader_next(reader, &o, NULL), UAPI16_READ_END);
        check_str(j.judged, " pkcs7:good");
        reader = uapi16_reader_free(reader);
        /* Before the first read, also where that found nothing yet. */
        check_eq(uapi16_reader_new(&reader), 0);
        check_eq(uapi16_reader_next(reader, &o, NULL), -EAGAIN);
        check_eq(uapi16_reader_set_verifier(reader, pkcs7, 1, &judge_ops, sizeof(judge_ops), &j), -EINVAL);
        check_eq(uapi16_reader_set_verify_flags(reader, 0), -EINVAL);
        reader = uapi16_reader_free(reader);

        /* One signature object that verified is enough, also where the
         * signature objects are passed over. The verifier judges each one
         * of its mechanisms once, in order, until one verified. */
        for (int handing_out = 0; handing_out < 2; handing_out++) {
                j = (struct judge) { 0 };
                check_eq(judged(verified, pkcs7, 1, 0, handing_out, &j, &e), UAPI16_READ_END);
                check(!e);
                check_str(j.judged, " pkcs7:bad pkcs7:declined pkcs7:good");
                manifest = read_all(verified, &size);
                check(j.signed_size > 0 && j.signed_size < size);
                check(memcmp(j.signed_part, manifest, j.signed_size) == 0);
                free(manifest);
                manifest = NULL;
                /* An empty record behind the signature object that verified
                 * is refused as anywhere else, and the manifest never ends.
                 * The verifier took the signed part and nothing more. */
                for (size_t i = 0; i < ELEMENTSOF(empty); i++) {
                        _cleanup_(closep) int fd = manifest_file(empty[i]);

                        j = (struct judge) { 0 };
                        r = judged(fd, pkcs7, 1, 0, handing_out, &j, &e);
                        check_eq(uapi16_error_manifest_problem(e), UAPI16_MANIFEST_PROBLEM_EMPTY_RECORD);
                        check_record(e, 3);
                        check_refused(r, &e, "emptyRecord", NULL, NULL);
                        check_str(j.judged, " pkcs7:good");
                        check_eq(j.signed_size, strlen(SIGNED_PART));
                        check(memcmp(j.signed_part, SIGNED_PART, j.signed_size) == 0);
                }
                /* Without one, the read of the trailer fails, and says what
                 * came. */
                j = (struct judge) { 0 };
                r = judged(refused, pkcs7, 1, 0, handing_out, &j, &e);
                check_error(r, e, UAPI16_ERROR_NOT_VERIFIED, EKEYREJECTED, NULL, CHECK_RECORD);
                check_record(e, 5);
                check_str(uapi16_error_message(e),
                          "manifest record 5: no signature object of pkcs7 verified: 2 came, 1 bad, 1 declined "
                          "(another key or algorithm, or good but not enough)");
                e = uapi16_error_free(e);
                j = (struct judge) { 0 };
                r = judged(others, pkcs7, 1, 0, handing_out, &j, &e);
                check_error(r, e, UAPI16_ERROR_UNSIGNED, ENOKEY, NULL, CHECK_RECORD);
                check_str(uapi16_error_message(e),
                          "manifest record 3: no signature object of pkcs7 came, and 1 of another mechanism did");
                e = uapi16_error_free(e);
                check_str(j.judged, "");
                /* Each mechanism needs one of its own with
                 * UAPI16_VERIFY_EVERY_MECHANISM, and unsigned comes first. */
                j = (struct judge) { 0 };
                check_eq(judged(each, both, 2, UAPI16_VERIFY_EVERY_MECHANISM, handing_out, &j, &e),
                         UAPI16_READ_END);
                check_str(j.judged, " openpgp:good pkcs7:bad pkcs7:good");
                j = (struct judge) { 0 };
                r = judged(one_good, both, 2, UAPI16_VERIFY_EVERY_MECHANISM, handing_out, &j, &e);
                check_error(r, e, UAPI16_ERROR_UNSIGNED, ENOKEY, NULL, CHECK_RECORD);
                check_str(uapi16_error_message(e), "manifest record 3: no signature object of openpgp came");
                e = uapi16_error_free(e);
                j = (struct judge) { 0 };
                r = judged(one_bad, both, 2, UAPI16_VERIFY_EVERY_MECHANISM, handing_out, &j, &e);
                check_error(r, e, UAPI16_ERROR_NOT_VERIFIED, EKEYREJECTED, NULL, CHECK_RECORD);
                check_str(uapi16_error_message(e),
                          "manifest record 4: no signature object of openpgp verified: 1 came, 1 bad");
                e = uapi16_error_free(e);
                j = (struct judge) { 0 };
                r = judged(refused, both, 2, UAPI16_VERIFY_EVERY_MECHANISM, handing_out, &j, &e);
                check_error(r, e, UAPI16_ERROR_NOT_VERIFIED, EKEYREJECTED, NULL, CHECK_RECORD);
                e = uapi16_error_free(e);
                j = (struct judge) { 0 };
                check_eq(judged(one_good, twice, 2, UAPI16_VERIFY_EVERY_MECHANISM, handing_out, &j, &e),
                         UAPI16_READ_END);

                /* What counts is UAPI16_VERDICT_VERIFIED, whatever the
                 * callback returns where it judged. */
                j = (struct judge) { 0 };
                r = judged(stored, pkcs7, 1, 0, handing_out, &j, &e);
                check_error(r, e, UAPI16_ERROR_NOT_VERIFIED, EKEYREJECTED, NULL, CHECK_RECORD);
                check(strstr(uapi16_error_message(e), "3 came, 1 bad, 2 declined"));
                e = uapi16_error_free(e);
                j = (struct judge) { 0 };
                check_eq(judged(positive, pkcs7, 1, 0, handing_out, &j, &e), UAPI16_READ_END);

                /* Four keys that all have to sign, in any order, with
                 * signatures by other keys and bad ones between them, and a
                 * key that signed twice. Three are not enough, and their
                 * good signatures count among the declined. */
                j = (struct judge) { .four = true };
                check_eq(judged(four, pkcs7, 1, 0, handing_out, &j, &e), UAPI16_READ_END);
                check_eq(j.signed_by, 0xf);
                check_str(j.judged, " pkcs7:good pkcs7:bad pkcs7:good pkcs7:good pkcs7:good pkcs7:good pkcs7:good");
                j = (struct judge) { .four = true };
                r = judged(three, pkcs7, 1, 0, handing_out, &j, &e);
                check_error(r, e, UAPI16_ERROR_NOT_VERIFIED, EKEYREJECTED, NULL, CHECK_RECORD);
                check(strstr(uapi16_error_message(e), "4 came, 1 bad, 3 declined"));
                e = uapi16_error_free(e);
        }

        /* A verdict this library doesn't have, and a callback that fails,
         * fail the call that consumes the signature object, about its
         * record, and end the reader. The first signature object waited
         * since the read that returned UAPI16_READ_SIGNATURES_BEGIN, and the
         * caller's object stays as it was. */
        {
                static const struct {
                        const char *signature;
                        int errno_;
                } failing[] = {
                        { "pkcs7:two", EOPNOTSUPP },
                        { "pkcs7:EPERM", EPERM },
                        { "pkcs7:EINTR", EIO },
                };

                for (size_t i = 0; i < ELEMENTSOF(failing); i++)
                        for (int handing_out = 0; handing_out < 2; handing_out++) {
                                _cleanup_(closep) int fd = signed_by((const char *const[]) {
                                        failing[i].signature, "pkcs7:good", NULL });

                                j = (struct judge) { 0 };
                                check_eq(uapi16_reader_open(fd, &reader, NULL), 0);
                                check_eq(uapi16_reader_set_verifier(reader, pkcs7, 1, &judge_ops,
                                                                    sizeof(judge_ops), &j),
                                         0);
                                check_eq(uapi16_reader_next(reader, &o, NULL), UAPI16_READ_ROOT);
                                check_eq(uapi16_reader_next(reader, &o, NULL), UAPI16_READ_FILE);
                                check_eq(uapi16_reader_next(reader, &o, NULL), UAPI16_READ_SIGNATURES_BEGIN);
                                check_eq(j.judged_size, 0);
                                check_eq(uapi16_signature_object_new("mine", &mine), 0);
                                kept = mine;
                                if (handing_out)
                                        r = uapi16_reader_next_signature(reader, &mine, &e);
                                else
                                        r = uapi16_reader_next(reader, &o, &e);
                                check_error(r, e, UAPI16_ERROR_CALLBACK, failing[i].errno_, NULL, CHECK_RECORD);
                                check_record(e, 2);
                                check(strstr(uapi16_error_message(e), "judging a signature object failed"));
                                e = uapi16_error_free(e);
                                check(mine == kept);
                                check_str(mechanism_of(mine), "mine");
                                mine = uapi16_signature_object_free(mine);
                                check_eq(uapi16_reader_next_signature(reader, &mine, NULL), -ESTALE);
                                check_eq(uapi16_reader_next(reader, &o, NULL), -ESTALE);
                                reader = uapi16_reader_free(reader);
                        }
        }

        /* A fed reader whose verifier failed takes nothing more. */
        {
                _cleanup_(closep) int fd = signed_by((const char *const[]) { "pkcs7:EPERM", NULL });
                _cleanup_(freep) char *bytes = read_all(fd, &size);
                size_t at = 0;

                j = (struct judge) { 0 };
                check_eq(uapi16_reader_new(&reader), 0);
                check_eq(uapi16_reader_set_verifier(reader, pkcs7, 1, &judge_ops, sizeof(judge_ops), &j), 0);
                while ((r = uapi16_reader_next(reader, &o, NULL)) > 0 || r == -EAGAIN)
                        if (r == -EAGAIN) {
                                check(at < size);
                                check_eq(uapi16_reader_feed(reader, bytes + at, size - at, &fed, NULL), 0);
                                at += fed;
                        }
                check_eq(r, -EPERM);
                check(at < size);
                r = uapi16_reader_feed(reader, bytes + at, size - at, &fed, &e);
                check_read_ended(r, &e, 2, NULL,
                                 "judging a signature object failed: Operation not permitted (os error 1)");
                reader = uapi16_reader_free(reader);
        }

        /* The two callbacks of a reader get the same pieces, its own first.
         * One that fails ends the reader before the other got the piece
         * where the own one failed. */
        for (int failing = 0; failing < 3; failing++) {
                log = (struct piece_log) { .fail_at = failing == 1 ? 2 : 0 };
                j = (struct judge) { .log = &log, .fail_at = failing == 2 ? 2 : 0 };
                check_eq(lseek(one_good, 0, SEEK_SET), 0);
                check_eq(uapi16_reader_open(one_good, &reader, NULL), 0);
                check_eq(uapi16_reader_set_signed_part_fn(reader, log_own, &log), 0);
                check_eq(uapi16_reader_set_verifier(reader, pkcs7, 1, &judge_ops, sizeof(judge_ops), &j), 0);
                while ((r = uapi16_reader_next(reader, &o, NULL)) > 0 && r != UAPI16_READ_SIGNATURES_BEGIN)
                        ;
                switch (failing) {
                case 0:
                        check_eq(r, UAPI16_READ_SIGNATURES_BEGIN);
                        check_eq(log.own_size, j.signed_size);
                        check(memcmp(log.own, j.signed_part, j.signed_size) == 0);
                        check(log.n > 0 && log.n % 2 == 0);
                        for (size_t i = 0; i < log.n; i++)
                                check_eq(log.order[i], i % 2 ? 'v' : 'o');
                        break;
                case 1:
                        check_eq(r, -EPERM);
                        check_eq(log.n, 2);
                        check(memcmp(log.order, "ov", 2) == 0);
                        break;
                default:
                        check_eq(r, -EPERM);
                        check_eq(log.n, 3);
                        check(memcmp(log.order, "ovo", 3) == 0);
                        break;
                }
                reader = uapi16_reader_free(reader);
        }

        /* One table, two readers read side by side, each with its own
         * state, and each verdict of its own manifest. */
        j = (struct judge) { 0 };
        k = (struct judge) { 0 };
        check_eq(lseek(verified, 0, SEEK_SET), 0);
        check_eq(lseek(refused, 0, SEEK_SET), 0);
        check_eq(uapi16_reader_open(verified, &reader, NULL), 0);
        check_eq(uapi16_reader_open(refused, &second, NULL), 0);
        check_eq(uapi16_reader_set_verifier(reader, pkcs7, 1, &judge_ops, sizeof(judge_ops), &j), 0);
        check_eq(uapi16_reader_set_verifier(second, pkcs7, 1, &judge_ops, sizeof(judge_ops), &k), 0);
        for (int i = 0; i < 3; i++) {
                check(uapi16_reader_next(reader, &o, NULL) > 0);
                check(uapi16_reader_next(second, &o, NULL) > 0);
        }
        for (int i = 0; i < 3; i++) {
                check_eq(uapi16_reader_next_signature(reader, &s, NULL), UAPI16_READ_SIGNATURE);
                check_eq(uapi16_reader_next_signature(second, &s, NULL), UAPI16_READ_SIGNATURE);
        }
        check_str(j.judged, " pkcs7:bad pkcs7:declined");
        check_str(k.judged, " pkcs7:bad pkcs7:declined");
        check_eq(uapi16_reader_next_signature(second, &s, NULL), -EKEYREJECTED);
        check_eq(uapi16_reader_next_signature(reader, &s, NULL), UAPI16_READ_SIGNATURE);
        check_eq(uapi16_reader_next_signature(reader, &s, NULL), UAPI16_READ_SIGNATURE);
        check_eq(uapi16_reader_next_signature(reader, &s, NULL), UAPI16_READ_END);
        check_str(j.judged, " pkcs7:bad pkcs7:declined pkcs7:good");
        check_str(k.judged, " pkcs7:bad pkcs7:declined");
        reader = uapi16_reader_free(reader);
        second = uapi16_reader_free(second);
}

/* The calls of test_reader_orders(), and the states of a reader. */
enum {
        CALL_SET_VERIFIER,
        CALL_SET_VERIFY_FLAGS,
        CALL_SET_MAX_SIGNATURES,
        CALL_NEXT,
        CALL_NEXT_SIGNATURE,
        CALL_ROOT,
        N_CALLS,
};
enum {
        STATE_MADE,
        STATE_STARTED,
        STATE_FILES,
        STATE_WAITING,
        STATE_SIGNATURES,
        STATE_END,
        STATE_FAILED,
        N_STATES,
};

/* Makes the call `call` of test_reader_orders() on `reader`, whose verifier
 * is `j` where the call sets one, and returns what it returned. */
static int reader_call(uapi16_reader *reader, int call, struct judge *j) {
        static const char *const pkcs7[] = { "pkcs7" };
        _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *s = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *o = NULL;
        const uapi16_file_object *root = NULL;

        switch (call) {
        case CALL_SET_VERIFIER:
                return uapi16_reader_set_verifier(reader, pkcs7, 1, &judge_ops, sizeof(judge_ops), j);
        case CALL_SET_VERIFY_FLAGS:
                return uapi16_reader_set_verify_flags(reader, UAPI16_VERIFY_NONE);
        case CALL_SET_MAX_SIGNATURES:
                return uapi16_reader_set_max_signatures(reader, UAPI16_SIGNATURES_MAX_DEFAULT);
        case CALL_NEXT:
                return uapi16_reader_next(reader, &o, NULL);
        case CALL_NEXT_SIGNATURE:
                return uapi16_reader_next_signature(reader, &s, NULL);
        default:
                return uapi16_reader_root(reader, &root);
        }
}

/* A reader of test_reader_orders() in the state `state`: of `fd` with the
 * verifier `j`, but in STATE_MADE, where it has none, and in STATE_STARTED
 * a fed one that has nothing yet. */
static uapi16_reader *reader_in(int state, int fd, struct judge *j) {
        /* How many of the reads below take the reader to each state. */
        static const size_t reads[N_STATES] = {
                [STATE_FILES] = 1, [STATE_WAITING] = 3, [STATE_SIGNATURES] = 4, [STATE_END] = 4, [STATE_FAILED] = 4,
        };
        const int last = state == STATE_SIGNATURES ? UAPI16_READ_SIGNATURE :
                         state == STATE_END        ? UAPI16_READ_END :
                                                     -EKEYREJECTED;
        const int steps[][2] = {
                { CALL_NEXT, UAPI16_READ_ROOT },
                { CALL_NEXT, UAPI16_READ_FILE },
                { CALL_NEXT, UAPI16_READ_SIGNATURES_BEGIN },
                { state == STATE_SIGNATURES ? CALL_NEXT_SIGNATURE : CALL_NEXT, last },
        };
        uapi16_reader *reader = NULL;

        if (state == STATE_STARTED)
                check_eq(uapi16_reader_new(&reader), 0);
        else {
                check_eq(lseek(fd, 0, SEEK_SET), 0);
                check_eq(uapi16_reader_open(fd, &reader, NULL), 0);
        }
        if (state != STATE_MADE)
                check_eq(reader_call(reader, CALL_SET_VERIFIER, j), 0);
        if (state == STATE_STARTED)
                check_eq(reader_call(reader, CALL_NEXT, j), -EAGAIN);
        for (size_t i = 0; i < reads[state]; i++)
                check_eq(reader_call(reader, steps[i][0], j), steps[i][1]);
        return reader;
}

/* The calls of a reader in each of its states, with what each returns and
 * the state it leaves, which the call after it shows: a reader takes its
 * configuration until its first read, also one that found nothing to read
 * yet, reads the signature objects once the file objects are done, and
 * says how it ended to every call after the end. In a child after fork()
 * every call fails with -ECHILD first, and changes nothing. */
struct orders {
        uapi16_reader *reader;
        struct judge *j;
};

static int every_call_in_a_child(void *argument) {
        struct orders *o = argument;

        for (int call = 0; call < N_CALLS; call++)
                check_eq(reader_call(o->reader, call, o->j), -ECHILD);
        return EXIT_SUCCESS;
}

static void test_reader_orders(void) {
        enum { ROOT_READ = UAPI16_READ_ROOT, FILE_READ = UAPI16_READ_FILE, BEGIN = UAPI16_READ_SIGNATURES_BEGIN };
        enum { SIGNATURE = UAPI16_READ_SIGNATURE, END = UAPI16_READ_END };
        /* Each call in each state: what it returns, and a call after it
         * with what that returns in the state the first one left. The
         * calls that configure the reader come first. */
        static const int table[N_STATES][N_CALLS][3] = {
                [STATE_MADE] = {
                        { 0, CALL_SET_VERIFIER, -EINVAL },
                        { 0, CALL_NEXT, ROOT_READ },
                        { 0, CALL_NEXT, ROOT_READ },
                        { ROOT_READ, CALL_NEXT, FILE_READ },
                        { -EINVAL, CALL_NEXT, ROOT_READ },
                        { -ENODATA, CALL_NEXT, ROOT_READ },
                },
                [STATE_STARTED] = {
                        { -EINVAL, CALL_NEXT, -EAGAIN },
                        { -EINVAL, CALL_NEXT, -EAGAIN },
                        { -EINVAL, CALL_NEXT, -EAGAIN },
                        { -EAGAIN, CALL_ROOT, -ENODATA },
                        { -EINVAL, CALL_NEXT, -EAGAIN },
                        { -ENODATA, CALL_NEXT, -EAGAIN },
                },
                [STATE_FILES] = {
                        { -EINVAL, CALL_NEXT, FILE_READ },
                        { -EINVAL, CALL_NEXT, FILE_READ },
                        { -EINVAL, CALL_NEXT, FILE_READ },
                        { FILE_READ, CALL_NEXT, BEGIN },
                        { -EINVAL, CALL_NEXT, FILE_READ },
                        { 0, CALL_NEXT, FILE_READ },
                },
                [STATE_WAITING] = {
                        { -EINVAL, CALL_NEXT_SIGNATURE, SIGNATURE },
                        { -EINVAL, CALL_NEXT_SIGNATURE, SIGNATURE },
                        { -EINVAL, CALL_NEXT_SIGNATURE, SIGNATURE },
                        { END, CALL_NEXT, END },
                        { SIGNATURE, CALL_NEXT_SIGNATURE, SIGNATURE },
                        { 0, CALL_NEXT_SIGNATURE, SIGNATURE },
                },
                [STATE_SIGNATURES] = {
                        { -EINVAL, CALL_NEXT_SIGNATURE, SIGNATURE },
                        { -EINVAL, CALL_NEXT_SIGNATURE, SIGNATURE },
                        { -EINVAL, CALL_NEXT_SIGNATURE, SIGNATURE },
                        { END, CALL_NEXT_SIGNATURE, END },
                        { SIGNATURE, CALL_NEXT_SIGNATURE, END },
                        { 0, CALL_NEXT_SIGNATURE, SIGNATURE },
                },
                [STATE_END] = {
                        { -EINVAL, CALL_NEXT, END },
                        { -EINVAL, CALL_NEXT, END },
                        { -EINVAL, CALL_NEXT, END },
                        { END, CALL_NEXT_SIGNATURE, END },
                        { END, CALL_NEXT, END },
                        { 0, CALL_NEXT, END },
                },
                [STATE_FAILED] = {
                        { -EINVAL, CALL_NEXT, -ESTALE },
                        { -EINVAL, CALL_NEXT, -ESTALE },
                        { -EINVAL, CALL_NEXT, -ESTALE },
                        { -ESTALE, CALL_NEXT_SIGNATURE, -ESTALE },
                        { -ESTALE, CALL_NEXT, -ESTALE },
                        { 0, CALL_NEXT, -ESTALE },
                },
        };
        _cleanup_(closep) int verified = signed_by((const char *const[]) { "pkcs7:bad", "pkcs7:good", NULL });
        _cleanup_(closep) int refused = signed_by((const char *const[]) { "pkcs7:bad", NULL });
        bool forks = wipes_on_fork();

        for (int state = 0; state < N_STATES; state++) {
                int fd = state == STATE_FAILED ? refused : verified;

                for (int call = 0; call < N_CALLS; call++) {
                        struct judge j = { 0 };
                        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = reader_in(state, fd, &j);

                        check_eq(reader_call(reader, call, &j), table[state][call][0]);
                        check_eq(reader_call(reader, table[state][call][1], &j), table[state][call][2]);
                }
                /* In a child each call fails for that first, and the
                 * reader of the parent is as it was. */
                if (forks) {
                        struct judge j = { 0 };
                        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = reader_in(state, fd, &j);
                        struct orders o = { .reader = reader, .j = &j };

                        check_eq(in_child(every_call_in_a_child, &o), EXIT_SUCCESS);
                        check_eq(reader_call(reader, table[state][CALL_ROOT][1], &j), table[state][CALL_ROOT][2]);
                }
        }
}

/* A signature object of `mechanism` with the data `data`, which a struct
 * judge judges by. */
static uapi16_signature_object *make_signature(const char *mechanism, const char *data) {
        uapi16_signature_object *s = NULL;

        check_eq(uapi16_signature_object_new(mechanism, &s), 0);
        check_eq(uapi16_signature_object_set_data(s, data, strlen(data)), 0);
        return s;
}

/* A writer with a verifier writes or adds a signature object only where the
 * verifier judged it UAPI16_VERDICT_VERIFIED, and refuses the others with
 * UAPI16_ERROR_NOT_VERIFIED, also one of another mechanism, which the
 * verifier never sees: they are not written and don't count, and the writer
 * goes on as if it had not been given them. A verifier that came before the
 * signed part takes it through ops->signed_part, after the callback of the
 * writer, and one that comes after takes none of it, and has no
 * ops->signed_part. A writer takes one verifier, and one that fails ends
 * it. */
static void test_writer_verifiers(void) {
        static const char *const pkcs7[] = { "pkcs7" };
        _cleanup_(closep) int fd = scratch_file(), behind_fd = scratch_file(), dir = make_dir(tmp_fd, "verifiers");
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_writer_freep) uapi16_writer *w = NULL;
        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *m = NULL;
        _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *report = NULL;
        _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *good = make_signature("pkcs7", "good"),
                                                                        *bad = make_signature("pkcs7", "bad"),
                                                                        *declined = make_signature("pkcs7", "declined"),
                                                                        *other = make_signature("openpgp", "good"),
                                                                        *failing = make_signature("pkcs7", "EPERM"),
                                                                        *two = make_signature("pkcs7", "two");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *a = make_object("a"), *b = make_object("b");
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        struct {
                uapi16_verifier_ops_t ops;
                const void *later;
        } later = { .ops = judge_ops, .later = &later };
        uapi16_verifier_ops_t without_verify = judge_ops, without_part = judge_ops;
        struct pieces taken = { .size = 0 };
        struct judge j = { 0 };
        size_t count = 0, size;
        int r;

        without_verify.verify = NULL;
        without_part.signed_part = NULL;

        /* What the call is given. */
        check_eq(uapi16_writer_set_verifier(NULL, pkcs7, 1, &judge_ops, sizeof(judge_ops), &j), -EINVAL);
        check_eq(uapi16_writer_open(fd, &w, NULL), 0);
        check_eq(uapi16_writer_set_signed_part_fn(w, keep_piece, &taken), 0);
        check_eq(uapi16_writer_set_verifier(w, pkcs7, 1, &without_verify, sizeof(judge_ops), &j), -EINVAL);
        check_eq(uapi16_writer_set_verifier(w, pkcs7, 0, &judge_ops, sizeof(judge_ops), &j), -EINVAL);
        check_eq(uapi16_writer_set_verifier(w, pkcs7, 1, &later.ops, sizeof(later), &j), -E2BIG);
        /* Before the writer began, the verifier takes the signed part from
         * its first byte, after the callback of the writer. */
        check_eq(uapi16_writer_set_verifier(w, pkcs7, 1, &judge_ops, sizeof(judge_ops), &j), 0);
        check_eq(uapi16_writer_set_verifier(w, pkcs7, 1, &without_part, sizeof(judge_ops), &j), -EINVAL);
        check_eq(uapi16_writer_begin(w, NULL, &e), 0);
        check_eq(uapi16_writer_write_file(w, a, &e), 0);
        check_eq(j.signed_size, taken.size);
        check(memcmp(j.signed_part, taken.bytes, taken.size) == 0);
        size = size_of(fd);
        r = uapi16_writer_write_signature(w, bad, &e);
        check_error(r, e, UAPI16_ERROR_NOT_VERIFIED, EKEYREJECTED, NULL, CHECK_RECORD);
        check_record(e, 2);
        check_str(uapi16_error_message(e),
                  "manifest record 2: the verifier of the writer, of pkcs7, did not verify the signature object: bad");
        e = uapi16_error_free(e);
        check_eq(uapi16_writer_write_signature(w, declined, NULL), -EKEYREJECTED);
        r = uapi16_writer_write_signature(w, other, &e);
        check_error(r, e, UAPI16_ERROR_NOT_VERIFIED, EKEYREJECTED, NULL, CHECK_RECORD);
        check(!strstr(uapi16_error_message(e), "openpgp"));
        e = uapi16_error_free(e);
        check_eq(size_of(fd), size);
        /* What was refused was not written: a file object still comes. */
        check_eq(uapi16_writer_write_file(w, b, &e), 0);
        check_eq(uapi16_writer_write_signature(w, good, &e), 0);
        check_str(j.judged, " pkcs7:bad pkcs7:declined pkcs7:good");
        check_eq(uapi16_writer_finish(w, &e), 0);
        check_eq(uapi16_writer_set_verifier(w, pkcs7, 1, &without_part, sizeof(judge_ops), &j), -ESTALE);
        w = uapi16_writer_free(w);
        check_eq(read_signatures(fd, false, 0, &count, &e), UAPI16_READ_END);
        check_eq(count, 1);

        /* Once the writer began, the verifier takes none of the signed part,
         * and judges what comes after it. What it refused doesn't count for
         * the finish of a writer for a signer. */
        empty(fd);
        j = (struct judge) { 0 };
        check_eq(uapi16_writer_open(fd, &w, NULL), 0);
        check_eq(uapi16_writer_set_signed_part_fn(w, keep_piece, &taken), 0);
        check_eq(uapi16_writer_begin(w, NULL, &e), 0);
        check_eq(uapi16_writer_set_verifier(w, pkcs7, 1, &judge_ops, sizeof(judge_ops), &j), -EINVAL);
        check_eq(uapi16_writer_set_verifier(w, pkcs7, 1, &without_part, sizeof(judge_ops), &j), 0);
        check_eq(uapi16_writer_write_signature(w, bad, NULL), -EKEYREJECTED);
        check_eq(j.signed_size, 0);
        check_eq(uapi16_writer_finish(w, NULL), -ENOKEY);
        w = uapi16_writer_free(w);

        /* A writer behind a signed part writes none, and takes no verifier
         * that would take it. */
        check_eq(uapi16_writer_open(behind_fd, &w, NULL), 0);
        check_eq(uapi16_writer_set_verifier(w, pkcs7, 1, &judge_ops, sizeof(judge_ops), &j), 0);
        check_misuse(uapi16_writer_begin_signatures(w, &e), &e, EINVAL);
        w = uapi16_writer_free(w);
        check_eq(uapi16_writer_open(behind_fd, &w, NULL), 0);
        check_eq(uapi16_writer_begin_signatures(w, NULL), 0);
        check_eq(uapi16_writer_set_verifier(w, pkcs7, 1, &without_part, sizeof(judge_ops), &j), 0);
        check_eq(uapi16_writer_write_signature(w, good, NULL), 0);
        check_eq(uapi16_writer_write_signature(w, declined, NULL), -EKEYREJECTED);
        w = uapi16_writer_free(w);

        /* A verifier that fails, or gives a verdict this library doesn't
         * have, ends the writer. */
        for (int i = 0; i < 2; i++) {
                empty(fd);
                check_eq(uapi16_writer_open(fd, &w, NULL), 0);
                check_eq(uapi16_writer_begin(w, NULL, NULL), 0);
                check_eq(uapi16_writer_set_verifier(w, pkcs7, 1, &without_part, sizeof(judge_ops), &j), 0);
                r = uapi16_writer_write_signature(w, i ? two : failing, &e);
                check_error(r, e, UAPI16_ERROR_CALLBACK, i ? EOPNOTSUPP : EPERM, NULL, CHECK_RECORD);
                check(strstr(uapi16_error_message(e), "judging a signature object failed"));
                e = uapi16_error_free(e);
                r = uapi16_writer_write_signature(w, good, &e);
                check_error(r, e, UAPI16_ERROR_ENDED, ESTALE, NULL, CHECK_RECORD);
                e = uapi16_error_free(e);
                check_eq(uapi16_writer_set_verifier(w, pkcs7, 1, &without_part, sizeof(judge_ops), &j), -ESTALE);
                check_eq(uapi16_writer_finish(w, NULL), -ESTALE);
                w = uapi16_writer_free(w);
        }

        /* A manifest writer takes the signed part in its verifier where it
         * came before, after the callback of
         * uapi16_manifest_writer_finish_signed_part(), and judges what comes
         * after. One that it doesn't add again reaches no verifier. */
        j = (struct judge) { 0 };
        taken = (struct pieces) { .size = 0 };
        check_eq(uapi16_manifest_writer_set_verifier(NULL, pkcs7, 1, &judge_ops, sizeof(judge_ops), &j), -EINVAL);
        m = open_writer(o);
        check_eq(uapi16_manifest_writer_set_verifier(m, pkcs7, 1, &without_verify, sizeof(judge_ops), &j), -EINVAL);
        check_eq(uapi16_manifest_writer_set_verifier(m, pkcs7, 1, &judge_ops, sizeof(judge_ops), &j), 0);
        check_eq(uapi16_manifest_writer_set_verifier(m, pkcs7, 1, &judge_ops, sizeof(judge_ops), &j), -EINVAL);
        check_eq(uapi16_manifest_writer_add_object(m, a, NULL), 0);
        check_eq(uapi16_manifest_writer_set_signed_part_fn(m, keep_piece, &taken), 0);
        check_eq(uapi16_manifest_writer_finish_signed_part(m, NULL, NULL), 0);
        check(taken.size > 0);
        check_eq(j.signed_size, taken.size);
        check(memcmp(j.signed_part, taken.bytes, taken.size) == 0);
        check_eq(uapi16_manifest_writer_add_signature(m, bad, NULL), -EKEYREJECTED);
        check_eq(uapi16_manifest_writer_add_signature(m, other, NULL), -EKEYREJECTED);
        check_eq(uapi16_manifest_writer_add_signature(m, good, NULL), 0);
        check_eq(uapi16_manifest_writer_add_signature(m, good, NULL), 0);
        check_str(j.judged, " pkcs7:bad pkcs7:good");
        check_eq(uapi16_manifest_writer_finish(m, &report, NULL), 0);
        m = uapi16_manifest_writer_free(m);

        /* Once the signed part is written, a verifier takes none of it. */
        m = open_writer(o);
        check_eq(uapi16_manifest_writer_finish_signed_part(m, NULL, NULL), 0);
        check_eq(uapi16_manifest_writer_set_verifier(m, pkcs7, 1, &judge_ops, sizeof(judge_ops), &j), -EINVAL);
        check_eq(uapi16_manifest_writer_set_verifier(m, pkcs7, 1, &without_part, sizeof(judge_ops), &j), 0);
        check_eq(uapi16_manifest_writer_add_signature(m, declined, NULL), -EKEYREJECTED);
        check_eq(uapi16_manifest_writer_finish(m, NULL, NULL), -ENOKEY);
        m = uapi16_manifest_writer_free(m);

        /* A verifier that fails ends the writer, and its new file goes. */
        check_eq(uapi16_manifest_writer_create_at(o, dir, "manifest", &m, NULL), 0);
        check_eq(uapi16_manifest_writer_finish_signed_part(m, NULL, NULL), 0);
        check_eq(uapi16_manifest_writer_set_verifier(m, pkcs7, 1, &without_part, sizeof(judge_ops), &j), 0);
        r = uapi16_manifest_writer_add_signature(m, failing, &e);
        check_error(r, e, UAPI16_ERROR_CALLBACK, EPERM, NULL, CHECK_RECORD);
        e = uapi16_error_free(e);
        /* Every call after it says what the verifier failed with, about
         * the record of the signature object, as for a writer of records. */
        r = uapi16_manifest_writer_add_signature(m, good, &e);
        check_write_ended(r, &e, 1, NULL, "judging a signature object failed");
        check_eq(uapi16_manifest_writer_set_max_signatures(m, 1), -ESTALE);
        check_eq(uapi16_manifest_writer_set_verifier(m, pkcs7, 1, &without_part, sizeof(judge_ops), &j), -ESTALE);
        r = uapi16_manifest_writer_finish(m, NULL, &e);
        check_write_ended(r, &e, 1, NULL, "judging a signature object failed");
        check_eq(uapi16_manifest_writer_finish_signed_part(m, NULL, NULL), -ESTALE);
        m = uapi16_manifest_writer_free(m);
        check_eq(count_entries(tmp_fd, "verifiers"), 0);
}

/* The calls and the states of test_writer_orders() and
 * test_manifest_writer_orders(). */
enum {
        W_BEGIN,
        W_BEGIN_SIGNATURES,
        W_WRITE_FILE,
        W_WRITE_SIGNATURE,
        W_FINISH,
        W_FINISH_UNSIGNED,
        W_SET_VERIFIER,
        W_SET_MAX_SIGNATURES,
        N_WRITER_CALLS,
};
enum {
        W_NEW,
        W_OPEN,
        W_SIGNED,
        W_ENDED,
        W_FINISHED,
        N_WRITER_STATES,
};
enum {
        M_ADD_OBJECT,
        M_FINISH_SIGNED_PART,
        M_ADD_SIGNATURE,
        M_FINISH,
        M_FINISH_UNSIGNED,
        M_SET_VERIFIER,
        M_SET_MAX_SIGNATURES,
        N_MANIFEST_CALLS,
};
enum {
        M_ADDING,
        M_SIGNED_NONE,
        M_SIGNED_SOME,
        M_ENDED,
        M_FINISHED,
        N_MANIFEST_STATES,
};

/* What the calls of the orders tests are given. */
static struct {
        uapi16_file_object *a, *b;
        uapi16_signature_object *good, *failing;
        uapi16_verifier_ops_t without_part;
        struct judge j;
} orders;

/* Makes the call `call` of test_writer_orders() on `w`. */
static int writer_call(uapi16_writer *w, int call) {
        static const char *const pkcs7[] = { "pkcs7" };

        switch (call) {
        case W_BEGIN:
                return uapi16_writer_begin(w, NULL, NULL);
        case W_BEGIN_SIGNATURES:
                return uapi16_writer_begin_signatures(w, NULL);
        case W_WRITE_FILE:
                return uapi16_writer_write_file(w, orders.b, NULL);
        case W_WRITE_SIGNATURE:
                return uapi16_writer_write_signature(w, orders.good, NULL);
        case W_FINISH:
                return uapi16_writer_finish(w, NULL);
        case W_FINISH_UNSIGNED:
                return uapi16_writer_finish_unsigned(w, NULL);
        case W_SET_VERIFIER:
                return uapi16_writer_set_verifier(w, pkcs7, 1, &orders.without_part, sizeof(orders.without_part),
                                                  &orders.j);
        default:
                return uapi16_writer_set_max_signatures(w, UAPI16_SIGNATURES_MAX_DEFAULT);
        }
}

/* A writer of records in the state `state`, which writes nowhere a test
 * looks. */
static uapi16_writer *writer_in(int state) {
        static const char *const pkcs7[] = { "pkcs7" };
        uapi16_writer *w = NULL;

        orders.j = (struct judge) { 0 };
        check_eq(uapi16_writer_open(null_fd, &w, NULL), 0);
        if (state == W_NEW)
                return w;
        check_eq(uapi16_writer_begin(w, NULL, NULL), 0);
        check_eq(uapi16_writer_write_file(w, orders.a, NULL), 0);
        switch (state) {
        case W_SIGNED:
                check_eq(uapi16_writer_write_signature(w, orders.good, NULL), 0);
                break;
        case W_ENDED:
                check_eq(uapi16_writer_set_verifier(w, pkcs7, 1, &orders.without_part, sizeof(orders.without_part),
                                                    &orders.j),
                         0);
                check_eq(uapi16_writer_write_signature(w, orders.failing, NULL), -EPERM);
                break;
        case W_FINISHED:
                check_eq(uapi16_writer_finish(w, NULL), 0);
                break;
        default:
                break;
        }
        return w;
}

/* Makes the call `call` of test_manifest_writer_orders() on `m`. */
static int manifest_writer_call(uapi16_manifest_writer *m, int call) {
        static const char *const pkcs7[] = { "pkcs7" };

        switch (call) {
        case M_ADD_OBJECT:
                return uapi16_manifest_writer_add_object(m, orders.b, NULL);
        case M_FINISH_SIGNED_PART:
                return uapi16_manifest_writer_finish_signed_part(m, NULL, NULL);
        case M_ADD_SIGNATURE:
                return uapi16_manifest_writer_add_signature(m, orders.good, NULL);
        case M_FINISH:
                return uapi16_manifest_writer_finish(m, NULL, NULL);
        case M_FINISH_UNSIGNED:
                return uapi16_manifest_writer_finish_unsigned(m, NULL, NULL);
        case M_SET_VERIFIER:
                return uapi16_manifest_writer_set_verifier(m, pkcs7, 1, &orders.without_part,
                                                           sizeof(orders.without_part), &orders.j);
        default:
                return uapi16_manifest_writer_set_max_signatures(m, UAPI16_SIGNATURES_MAX_DEFAULT);
        }
}

/* A manifest writer of the options `o` in the state `state`. */
static uapi16_manifest_writer *manifest_writer_in(const uapi16_manifest_options *o, int state) {
        static const char *const pkcs7[] = { "pkcs7" };
        uapi16_manifest_writer *m = open_writer(o);

        orders.j = (struct judge) { 0 };
        check_eq(uapi16_manifest_writer_add_object(m, orders.a, NULL), 0);
        if (state == M_ADDING)
                return m;
        check_eq(uapi16_manifest_writer_finish_signed_part(m, NULL, NULL), 0);
        switch (state) {
        case M_SIGNED_SOME:
                check_eq(uapi16_manifest_writer_add_signature(m, orders.good, NULL), 0);
                break;
        case M_ENDED:
                check_eq(uapi16_manifest_writer_set_verifier(m, pkcs7, 1, &orders.without_part,
                                                             sizeof(orders.without_part), &orders.j),
                         0);
                check_eq(uapi16_manifest_writer_add_signature(m, orders.failing, NULL), -EPERM);
                break;
        case M_FINISHED:
                check_eq(uapi16_manifest_writer_finish(m, NULL, NULL), -ENOKEY);
                break;
        default:
                break;
        }
        return m;
}

struct writer_orders {
        uapi16_writer *w;
        uapi16_manifest_writer *m;
};

/* Every call fails with -ECHILD first in a child, for each writer. */
static int every_writer_call_in_a_child(void *argument) {
        struct writer_orders *o = argument;

        for (int call = 0; call < N_WRITER_CALLS; call++)
                check_eq(writer_call(o->w, call), -ECHILD);
        for (int call = 0; call < N_MANIFEST_CALLS; call++)
                check_eq(manifest_writer_call(o->m, call), -ECHILD);
        return EXIT_SUCCESS;
}

/* The calls of a writer of records in each of its states, with what each
 * returns and the state it leaves, which the call after it shows: a new
 * writer takes its configuration and writes nothing until it began, once,
 * a writer that wrote a signature object takes no file object after it,
 * and one that ended or is finished takes nothing more. In a child after
 * fork() every call fails with -ECHILD first. */
static void test_writer_orders(void) {
        static const int table[N_WRITER_STATES][N_WRITER_CALLS][3] = {
                [W_NEW] = {
                        { 0, W_WRITE_FILE, 0 },
                        { 0, W_WRITE_FILE, -EBADMSG },
                        { -EINVAL, W_BEGIN, 0 },
                        { -EINVAL, W_BEGIN, 0 },
                        { -EINVAL, W_BEGIN, -ESTALE },
                        { -EINVAL, W_BEGIN, -ESTALE },
                        { 0, W_SET_VERIFIER, -EINVAL },
                        { 0, W_BEGIN, 0 },
                },
                [W_OPEN] = {
                        { -EINVAL, W_WRITE_SIGNATURE, 0 },
                        { -EINVAL, W_WRITE_SIGNATURE, 0 },
                        { 0, W_WRITE_SIGNATURE, 0 },
                        { 0, W_WRITE_FILE, -EBADMSG },
                        { 0, W_FINISH, 0 },
                        { 0, W_WRITE_FILE, -ESTALE },
                        { 0, W_SET_VERIFIER, -EINVAL },
                        { 0, W_WRITE_SIGNATURE, 0 },
                },
                [W_SIGNED] = {
                        { -EINVAL, W_FINISH, 0 },
                        { -EINVAL, W_FINISH, 0 },
                        { -EBADMSG, W_FINISH, 0 },
                        { 0, W_FINISH, 0 },
                        { 0, W_FINISH, 0 },
                        { -EINVAL, W_FINISH, 0 },
                        { 0, W_SET_VERIFIER, -EINVAL },
                        { -EINVAL, W_FINISH, 0 },
                },
                [W_ENDED] = {
                        { -ESTALE, W_FINISH, -ESTALE },
                        { -ESTALE, W_FINISH, -ESTALE },
                        { -ESTALE, W_FINISH, -ESTALE },
                        { -ESTALE, W_FINISH, -ESTALE },
                        { -ESTALE, W_FINISH, -ESTALE },
                        { -ESTALE, W_FINISH, -ESTALE },
                        { -ESTALE, W_FINISH, -ESTALE },
                        { -ESTALE, W_FINISH, -ESTALE },
                },
                [W_FINISHED] = {
                        { -ESTALE, W_FINISH, 0 },
                        { -ESTALE, W_FINISH, 0 },
                        { -ESTALE, W_FINISH, 0 },
                        { -ESTALE, W_FINISH, 0 },
                        { 0, W_FINISH_UNSIGNED, 0 },
                        { 0, W_FINISH, 0 },
                        { -ESTALE, W_FINISH, 0 },
                        { -ESTALE, W_FINISH, 0 },
                },
        };
        static const int manifest_table[N_MANIFEST_STATES][N_MANIFEST_CALLS][3] = {
                [M_ADDING] = {
                        { 0, M_FINISH_SIGNED_PART, 0 },
                        { 0, M_ADD_OBJECT, -EINVAL },
                        { -EINVAL, M_ADD_OBJECT, 0 },
                        { 0, M_FINISH, 0 },
                        { 0, M_ADD_OBJECT, -ESTALE },
                        { 0, M_SET_VERIFIER, -EINVAL },
                        { 0, M_ADD_OBJECT, 0 },
                },
                [M_SIGNED_NONE] = {
                        { -EINVAL, M_ADD_SIGNATURE, 0 },
                        { 0, M_ADD_SIGNATURE, 0 },
                        { 0, M_FINISH_UNSIGNED, -EINVAL },
                        { -ENOKEY, M_FINISH, -ENOKEY },
                        { 0, M_ADD_SIGNATURE, -ESTALE },
                        { 0, M_SET_VERIFIER, -EINVAL },
                        { 0, M_ADD_SIGNATURE, 0 },
                },
                [M_SIGNED_SOME] = {
                        { -EINVAL, M_FINISH, 0 },
                        { 0, M_FINISH, 0 },
                        { 0, M_FINISH, 0 },
                        { 0, M_FINISH, 0 },
                        { -EINVAL, M_FINISH, 0 },
                        { 0, M_SET_VERIFIER, -EINVAL },
                        { -EINVAL, M_FINISH, 0 },
                },
                [M_ENDED] = {
                        { -ESTALE, M_FINISH, -ESTALE },
                        { -ESTALE, M_FINISH, -ESTALE },
                        { -ESTALE, M_FINISH, -ESTALE },
                        { -ESTALE, M_FINISH, -ESTALE },
                        { -ESTALE, M_FINISH, -ESTALE },
                        { -ESTALE, M_FINISH, -ESTALE },
                        { -ESTALE, M_FINISH, -ESTALE },
                },
                [M_FINISHED] = {
                        { -ESTALE, M_FINISH, -ENOKEY },
                        { 0, M_FINISH, -ENOKEY },
                        { -ESTALE, M_FINISH, -ENOKEY },
                        { -ENOKEY, M_FINISH_UNSIGNED, -ENOKEY },
                        { -ENOKEY, M_FINISH, -ENOKEY },
                        { -ESTALE, M_FINISH, -ENOKEY },
                        { -ESTALE, M_FINISH, -ENOKEY },
                },
        };
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        bool forks = wipes_on_fork();

        orders.a = make_object("a");
        orders.b = make_object("b");
        orders.good = make_signature("pkcs7", "good");
        orders.failing = make_signature("pkcs7", "EPERM");
        orders.without_part = judge_ops;
        orders.without_part.signed_part = NULL;
        for (int state = 0; state < N_WRITER_STATES; state++) {
                for (int call = 0; call < N_WRITER_CALLS; call++) {
                        _cleanup_(uapi16_writer_freep) uapi16_writer *w = writer_in(state);

                        check_eq(writer_call(w, call), table[state][call][0]);
                        check_eq(writer_call(w, table[state][call][1]), table[state][call][2]);
                }
        }
        for (int state = 0; state < N_MANIFEST_STATES; state++) {
                for (int call = 0; call < N_MANIFEST_CALLS; call++) {
                        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *m = manifest_writer_in(o, state);

                        check_eq(manifest_writer_call(m, call), manifest_table[state][call][0]);
                        check_eq(manifest_writer_call(m, manifest_table[state][call][1]), manifest_table[state][call][2]);
                }
        }
        /* In a child each call fails for that first, and the writers of the
         * parent are as they were. */
        if (forks) {
                _cleanup_(uapi16_writer_freep) uapi16_writer *w = writer_in(W_OPEN);
                _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *m = manifest_writer_in(o, M_SIGNED_NONE);
                struct writer_orders child = { .w = w, .m = m };

                check_eq(in_child(every_writer_call_in_a_child, &child), EXIT_SUCCESS);
                check_eq(writer_call(w, W_WRITE_SIGNATURE), 0);
                check_eq(manifest_writer_call(m, M_ADD_SIGNATURE), 0);
        }
        orders.a = uapi16_file_object_free(orders.a);
        orders.b = uapi16_file_object_free(orders.b);
        orders.good = uapi16_signature_object_free(orders.good);
        orders.failing = uapi16_signature_object_free(orders.failing);
}

/* A contents object that says that the data of a file object is a part of
 * all of the data in the file blobs/1, which is stored in gzip, from the
 * byte at offset 1 on. */
static uapi16_contents_object *make_part_in_file(void) {
        uapi16_contents_object *c = make_contents("blobs/1");
        uapi16_sha256_digest_t hash, original;

        unhex(SHA256_OF_HELLO, &hash);
        unhex(SHA256_OF_ABC, &original);
        check_eq(uapi16_contents_object_set_encoding(c, "gzip"), 0);
        check_eq(uapi16_contents_object_set_encoded_size(c, 25), 0);
        check_eq(uapi16_contents_object_set_encoded_sha256(c, &hash), 0);
        check_eq(uapi16_contents_object_set_original_size(c, 3), 0);
        check_eq(uapi16_contents_object_set_original_sha256(c, &original), 0);
        check_eq(uapi16_contents_object_set_offset(c, 1), 0);
        return c;
}

static void test_contents_objects(void) {
        static const char binary[] = { 'a', 0, 'b', (char) 0xff };
        _cleanup_(closep) int written = scratch_file(), refused = scratch_file();
        _cleanup_(uapi16_writer_freep) uapi16_writer *w = NULL;
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_contents_object_freep) uapi16_contents_object *c = NULL, *none = NULL;
        _cleanup_(uapi16_contents_object_freep) uapi16_contents_object *in_file = NULL, *at_url = NULL;
        _cleanup_(uapi16_contents_object_freep) uapi16_contents_object *literal = NULL;
        _cleanup_(uapi16_contents_object_freep) uapi16_contents_object *whole = NULL;
        const uapi16_contents_object *got = NULL, *given = NULL;
        uapi16_contents_object *too_many[UAPI16_CONTENTS_MAX + 1];
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *part = make_object("part");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *hashed = make_object("hashed");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *carried = make_object("carried");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *fetched = make_object("fetched");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *read = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        uapi16_sha256_digest_t hash, original, read_hash = { .bytes = { 0 } };
        char url[] = "https://example.com/blob", header[] = "Accept";
        const char *file, *name = NULL, *value = NULL;
        uapi16_http_header_t field;
        uint64_t number = 77;
        size_t count = 77, size = 77;
        const void *bytes;
        int r;

        unhex(SHA256_OF_HELLO, &hash);
        unhex(SHA256_OF_ABC, &original);

        /* A new one names no place: the data is in the file of the file
         * object's own name, from its start, as it is stored. It says
         * nothing else. */
        check_eq(uapi16_contents_object_new(&c), 0);
        check(c);
        file = NULL;
        bytes = NULL;
        check_eq(uapi16_contents_object_file(c, &file), -ENODATA);
        check_eq(uapi16_contents_object_url(c, &file), -ENODATA);
        check_eq(uapi16_contents_object_literal(c, &bytes, &size), -ENODATA);
        check_eq(uapi16_contents_object_encoding(c, &file), -ENODATA);
        check(!file && !bytes && size == 77);
        check_eq(uapi16_contents_object_encoded_size(c, &number), -ENODATA);
        check_eq(uapi16_contents_object_encoded_sha256(c, &read_hash), -ENODATA);
        check_eq(uapi16_contents_object_original_size(c, &number), -ENODATA);
        check_eq(uapi16_contents_object_original_sha256(c, &read_hash), -ENODATA);
        check_eq(number, 77);
        check_eq(read_hash.bytes[0], 0);
        check_eq(uapi16_contents_object_offset(c, &number), 0);
        check_eq(number, 0);
        check_eq(uapi16_contents_object_http_headers(c, &count), 0);
        check_eq(count, 0);
        check_eq(http_header_of(c, 0, &name, &value), -EINVAL);
        check(!name && !value);

        /* It needs a pointer to be stored in. */
        check_eq(uapi16_contents_object_new(NULL), -EINVAL);

        /* It names a file, a URL or a literal, each in place of the one
         * before, and keeps a copy of what it is given. The string of a
         * place stays until the object names another one. */
        check_eq(uapi16_contents_object_set_file(c, "blobs/1", &e), 0);
        file = file_of(c);
        check_str(file, "blobs/1");
        check(file_of(c) == file);
        check_eq(uapi16_contents_object_set_url(c, url), 0);
        url[0] = 'H';
        check(!file_of(c));
        check_str(url_of(c), "https://example.com/blob");
        check_eq(uapi16_contents_object_set_literal(c, binary, sizeof(binary)), 0);
        check(!url_of(c));
        bytes = contents_literal_of(c, &size);
        check_same(bytes, size, binary, sizeof(binary));
        check(contents_literal_of(c, NULL));
        /* A literal of no bytes is one, and its pointer is not read. */
        check_eq(uapi16_contents_object_set_literal(c, unreadable(), 0), 0);
        size = 77;
        check(contents_literal_of(c, &size));
        check_eq(size, 0);
        check_eq(uapi16_contents_object_set_file(c, "blobs/1", &e), 0);
        size = 77;
        check(!contents_literal_of(c, &size));
        check_eq(size, 0);
        /* A file is a name as a file object has one, but for the empty
         * one, see test_names(). One that is refused leaves the object as
         * it was. */
        r = uapi16_contents_object_set_file(c, "a//b", &e);
        check_error(r, e, UAPI16_ERROR_INVALID_ARGUMENT, EINVAL, NULL, CHECK_NAME);
        check_eq(uapi16_error_name_problem(e), UAPI16_NAME_PROBLEM_EMPTY_COMPONENT);
        e = uapi16_error_free(e);
        check_str(file_of(c), "blobs/1");

        /* How the data is stored, all of it, and where the data of the file
         * object starts in it. */
        check_eq(uapi16_contents_object_set_encoding(c, "gzip"), 0);
        check_str(encoding_of(c), "gzip");
        check_eq(uapi16_contents_object_set_encoded_size(c, 25), 0);
        check_eq(uapi16_contents_object_encoded_size(c, &number), 0);
        check_eq(number, 25);
        check_eq(uapi16_contents_object_set_encoded_sha256(c, &hash), 0);
        check_eq(uapi16_contents_object_encoded_sha256(c, &read_hash), 0);
        check_same(&read_hash, sizeof(read_hash), &hash, sizeof(hash));
        check_eq(uapi16_contents_object_set_original_size(c, 3), 0);
        check_eq(uapi16_contents_object_original_size(c, &number), 0);
        check_eq(number, 3);
        check_eq(uapi16_contents_object_set_original_sha256(c, &original), 0);
        check_eq(uapi16_contents_object_original_sha256(c, &read_hash), 0);
        check_same(&read_hash, sizeof(read_hash), &original, sizeof(original));
        check_eq(uapi16_contents_object_set_offset(c, 1), 0);
        check_eq(uapi16_contents_object_offset(c, &number), 0);
        check_eq(number, 1);

        /* The header fields of the HTTP requests for the data, in the
         * order they were added, of which the object keeps copies. */
        check_eq(uapi16_contents_object_add_http_header(c, header, "*/*"), 0);
        header[0] = 'a';
        check_eq(uapi16_contents_object_add_http_header(c, "Authorization", "Bearer x"), 0);
        check_eq(uapi16_contents_object_http_headers(c, &count), 0);
        check_eq(count, 2);
        check_eq(uapi16_contents_object_http_header(c, 0, &field), 0);
        check_str(field.name, "Accept");
        check_str(field.value, "*/*");
        check_eq(uapi16_contents_object_http_header(c, 1, &field), 0);
        check_str(field.name, "Authorization");
        check_str(field.value, "Bearer x");
        /* A field beyond the last one stores nothing, and it needs a
         * pointer to be stored in. */
        field = (uapi16_http_header_t) { .name = NULL, .value = NULL };
        check_eq(uapi16_contents_object_http_header(c, 2, &field), -EINVAL);
        check_eq(uapi16_contents_object_http_header(c, SIZE_MAX, &field), -EINVAL);
        check_eq(uapi16_contents_object_http_header(c, 0, NULL), -EINVAL);
        check(!field.name && !field.value);
        /* A field of a name the object has, in any case, takes the place of
         * the one it has, so adding one again changes nothing. */
        for (int i = 0; i < 2; i++) {
                check_eq(uapi16_contents_object_add_http_header(c, "accept", "text/plain"), 0);
                check_eq(uapi16_contents_object_http_headers(c, &count), 0);
                check_eq(count, 2);
                check_eq(uapi16_contents_object_http_header(c, 0, &field), 0);
                check_str(field.name, "accept");
                check_str(field.value, "text/plain");
                check_eq(uapi16_contents_object_http_header(c, 1, &field), 0);
                check_str(field.name, "Authorization");
        }
        check_eq(uapi16_contents_object_add_http_header(c, "Accept", "*/*"), 0);
        check_eq(uapi16_contents_object_http_headers(c, &count), 0);
        check_eq(count, 2);

        /* A call that is not valid changes nothing and stores nothing. A
         * string has to be UTF-8. */
        number = count = 77;
        check_misuse(uapi16_contents_object_set_file(NULL, "blobs/1", &e), &e, EINVAL);
        check_eq(uapi16_contents_object_set_url(NULL, url), -EINVAL);
        check_eq(uapi16_contents_object_set_url(c, "https://\xff"), -EINVAL);
        check_eq(uapi16_contents_object_set_literal(NULL, "x", 1), -EINVAL);
        check_eq(uapi16_contents_object_set_encoding(NULL, "gzip"), -EINVAL);
        check_eq(uapi16_contents_object_set_encoding(c, "\xff"), -EINVAL);
        check_eq(uapi16_contents_object_set_encoded_size(NULL, 1), -EINVAL);
        check_eq(uapi16_contents_object_set_encoded_sha256(NULL, &hash), -EINVAL);
        check_eq(uapi16_contents_object_set_original_size(NULL, 1), -EINVAL);
        check_eq(uapi16_contents_object_set_original_sha256(NULL, &hash), -EINVAL);
        check_eq(uapi16_contents_object_set_offset(NULL, 1), -EINVAL);
        check_eq(uapi16_contents_object_set_http_headers(NULL, NULL, 0), -EINVAL);
        check_eq(uapi16_contents_object_add_http_header(NULL, "Accept", "*/*"), -EINVAL);
        check_eq(uapi16_contents_object_add_http_header(c, NULL, "*/*"), -EINVAL);
        check_eq(uapi16_contents_object_add_http_header(c, "Accept", NULL), -EINVAL);
        check_eq(uapi16_contents_object_encoded_size(NULL, &number), -EINVAL);
        check_eq(uapi16_contents_object_encoded_size(c, NULL), -EINVAL);
        check_eq(uapi16_contents_object_encoded_sha256(c, NULL), -EINVAL);
        check_eq(uapi16_contents_object_original_size(NULL, &number), -EINVAL);
        check_eq(uapi16_contents_object_original_sha256(NULL, &read_hash), -EINVAL);
        check_eq(uapi16_contents_object_offset(NULL, &number), -EINVAL);
        check_eq(uapi16_contents_object_offset(c, NULL), -EINVAL);
        check_eq(uapi16_contents_object_http_headers(NULL, &count), -EINVAL);
        check_eq(uapi16_contents_object_http_headers(c, NULL), -EINVAL);
        check_eq(http_header_of(NULL, 0, &name, &value), -EINVAL);
        check(number == 77 && count == 77 && !name && !value);
        file = NULL;
        bytes = NULL;
        size = 77;
        check_eq(uapi16_contents_object_file(NULL, &file), -EINVAL);
        check_eq(uapi16_contents_object_url(NULL, &file), -EINVAL);
        check_eq(uapi16_contents_object_encoding(NULL, &file), -EINVAL);
        check_eq(uapi16_contents_object_literal(NULL, &bytes, &size), -EINVAL);
        check_eq(uapi16_contents_object_file(c, NULL), -EINVAL);
        check_eq(uapi16_contents_object_url(c, NULL), -EINVAL);
        check_eq(uapi16_contents_object_encoding(c, NULL), -EINVAL);
        check_eq(uapi16_contents_object_literal(c, &bytes, NULL), -EINVAL);
        check_eq(uapi16_contents_object_literal(c, NULL, &size), -EINVAL);
        check(!file && !bytes && size == 77);
        check_str(file_of(c), "blobs/1");
        check_str(encoding_of(c), "gzip");
        check_eq(uapi16_contents_object_http_headers(c, &count), 0);
        check_eq(count, 2);

        /* A URL or a literal of NULL names no place, as a file of NULL
         * does, whatever the size is. */
        check_eq(uapi16_contents_object_set_url(c, NULL), 0);
        check(!file_of(c));
        check_eq(uapi16_contents_object_url(c, &file), -ENODATA);
        check_eq(uapi16_contents_object_set_literal(c, "x", 1), 0);
        check_eq(uapi16_contents_object_set_literal(c, NULL, 1), 0);
        check_eq(uapi16_contents_object_literal(c, &bytes, &size), -ENODATA);
        check(!file);
        check_eq(uapi16_contents_object_set_file(c, "blobs/1", &e), 0);
        check_str(file_of(c), "blobs/1");

        /* Written and read back with their file objects, as they were: a
         * part of all of the data in a file, which is at a URL as well,
         * both stored in an encoding, and data that the manifest carries.
         * A caller takes the first of them it can use. A file object takes
         * the contents objects it is given. */
        in_file = make_part_in_file();
        check_eq(uapi16_contents_object_new(&at_url), 0);
        check_eq(uapi16_contents_object_set_url(at_url, "https://example.com/blob"), 0);
        check_eq(uapi16_contents_object_set_encoding(at_url, "zstd"), 0);
        check_eq(uapi16_contents_object_set_original_size(at_url, 3), 0);
        check_eq(uapi16_contents_object_set_offset(at_url, 1), 0);
        check_eq(uapi16_contents_object_add_http_header(at_url, "Authorization", "Bearer x"), 0);
        check_eq(uapi16_contents_object_add_http_header(at_url, "Accept", "*/*"), 0);
        check_eq(uapi16_file_object_set_size(part, 2), 0);
        check_eq(uapi16_file_object_add_contents_object(part, &in_file), 0);
        check_eq(uapi16_file_object_add_contents_object(part, &at_url), 0);
        check(!in_file && !at_url);
        {
                uapi16_source_t s;

                /* One that decodes nothing can take neither. */
                check(first_source(part, SOURCE_KINDS, &s));
                check_eq(s.kind, UAPI16_SOURCE_KIND_FILE);
                check_str(s.encoding, "gzip");
                check_eq(s.refused, UAPI16_REFUSED_ENCODING);
        }
        check_eq(uapi16_contents_object_new(&literal), 0);
        check_eq(uapi16_contents_object_set_literal(literal, binary, sizeof(binary)), 0);
        check_eq(uapi16_file_object_add_contents_object(carried, &literal), 0);
        check(!literal);
        check_eq(source_kind_of(carried), UAPI16_SOURCE_KIND_LITERAL);
        /* The literal gives the size of the data. */
        check_eq(uapi16_file_object_size(carried, &number), 0);
        check_eq(number, sizeof(binary));
        w = begin_records(NULL, written);
        check_eq(uapi16_writer_write_file(w, carried, &e), 0);
        check_eq(uapi16_writer_write_file(w, part, &e), 0);
        check_eq(uapi16_writer_finish(w, &e), 0);
        w = uapi16_writer_free(w);
        reader = open_reader(written);
        check_eq(uapi16_reader_next(reader, &read, &e), UAPI16_READ_FILE);
        check_same_object(carried, read);
        check_eq(uapi16_reader_next(reader, &read, &e), UAPI16_READ_FILE);
        check_same_object(part, read);
        count = 77;
        check_eq(uapi16_file_object_contents(read, &count), 0);
        check_eq(count, 2);
        check_eq(uapi16_file_object_contents_object(read, 1, &got), 0);
        check_eq(uapi16_file_object_contents_object(part, 1, &given), 0);
        check_same_contents(given, got);
        check_eq(http_header_of(got, 0, &name, NULL), 0);
        check_str(name, "Accept");
        name = NULL;
        check_eq(uapi16_reader_next(reader, &read, &e), UAPI16_READ_END);
        check(!e);

        /* A writer refuses what a reader refuses: header fields without a
         * URL, a URL that is no absolute URI, an encoding without a name,
         * data that starts past the end of all of it, and more than
         * UAPI16_CONTENTS_MAX contents objects. It goes on as if it had not
         * been given the object. It takes what a reader takes, a URL of
         * any scheme and the encoding that stands for none among it, which
         * a consumer refuses. */
        w = begin_records(NULL, refused);
        none = make_contents("blobs/1");
        check_eq(uapi16_contents_object_add_http_header(none, "Accept", "*/*"), 0);
        check_eq(uapi16_file_object_set_contents(part, &none, 1), 0);
        check_refused(uapi16_writer_write_file(w, part, &e), &e, "contents", "part", "httpHeaders");
        check_eq(uapi16_contents_object_new(&at_url), 0);
        check_eq(uapi16_contents_object_set_url(at_url, "example.com/blob"), 0);
        check_eq(uapi16_file_object_set_contents(part, &at_url, 1), 0);
        check_refused(uapi16_writer_write_file(w, part, &e), &e, "contents", "part", "url");
        check_eq(uapi16_contents_object_new(&none), 0);
        check_eq(uapi16_contents_object_set_encoding(none, ""), 0);
        check_eq(uapi16_file_object_set_contents(part, &none, 1), 0);
        check_refused(uapi16_writer_write_file(w, part, &e), &e, "contents", "part", "encoding");
        check_eq(uapi16_contents_object_new(&none), 0);
        check_eq(uapi16_contents_object_set_url(none, "ftp://example.com/blob"), 0);
        check_eq(uapi16_contents_object_set_encoding(none, "identity"), 0);
        check_eq(uapi16_file_object_add_contents_object(fetched, &none), 0);
        /* A scheme is a scheme in any case. */
        check_eq(uapi16_contents_object_new(&none), 0);
        check_eq(uapi16_contents_object_set_url(none, "HTTP://example.com/blob"), 0);
        check_eq(uapi16_file_object_add_contents_object(fetched, &none), 0);
        check_eq(uapi16_contents_object_new(&none), 0);
        check_eq(uapi16_contents_object_set_url(none, "Https://example.com/blob"), 0);
        check_eq(uapi16_file_object_add_contents_object(fetched, &none), 0);
        check_eq(uapi16_writer_write_file(w, fetched, &e), 0);
        check_eq(uapi16_contents_object_new(&none), 0);
        check_eq(uapi16_contents_object_set_original_size(none, 3), 0);
        check_eq(uapi16_contents_object_set_offset(none, 4), 0);
        check_eq(uapi16_file_object_set_contents(part, &none, 1), 0);
        check_refused(uapi16_writer_write_file(w, part, &e), &e, "contents", "part", "offset");
        /* A file object takes more than that, one at a time and all at
         * once. */
        check_eq(uapi16_file_object_set_contents(part, NULL, 0), 0);
        for (size_t i = 0; i < UAPI16_CONTENTS_MAX + 1; i++) {
                in_file = make_part_in_file();
                check_eq(uapi16_file_object_add_contents_object(part, &in_file), 0);
        }
        check_refused(uapi16_writer_write_file(w, part, &e), &e, "contents", "part", "contents");
        for (size_t i = 0; i < ELEMENTSOF(too_many); i++)
                too_many[i] = make_part_in_file();
        check_eq(uapi16_file_object_set_contents(part, too_many, ELEMENTSOF(too_many)), 0);
        for (size_t i = 0; i < ELEMENTSOF(too_many); i++)
                check(!too_many[i]);
        count = 77;
        check_eq(uapi16_file_object_contents(part, &count), 0);
        check_eq(count, UAPI16_CONTENTS_MAX + 1);
        check_refused(uapi16_writer_write_file(w, part, &e), &e, "contents", "part", "contents");
        check_eq(uapi16_file_object_set_contents(part, NULL, 0), 0);
        for (size_t i = 0; i < UAPI16_CONTENTS_MAX; i++) {
                in_file = make_part_in_file();
                check_eq(uapi16_file_object_add_contents_object(part, &in_file), 0);
        }
        check_eq(uapi16_writer_write_file(w, part, &e), 0);
        check_eq(uapi16_writer_finish(w, &e), 0);
        check(!e);
        /* A reader reads back what the writer took, as it was. */
        reader = uapi16_reader_free(reader);
        reader = open_reader(refused);
        check_eq(uapi16_reader_next(reader, &read, &e), UAPI16_READ_FILE);
        check_same_object(fetched, read);
        check_eq(uapi16_reader_next(reader, &read, &e), UAPI16_READ_FILE);
        check_same_object(part, read);
        check_eq(uapi16_reader_next(reader, &read, &e), UAPI16_READ_END);

        /* A setter takes away what the object can do without: a file of
         * NULL the place, NULL the encoding, a hash and the header fields,
         * and UAPI16_SIZE_NONE a size. Taking away what is not there is
         * fine. */
        check_eq(uapi16_contents_object_set_file(c, NULL, &e), 0);
        check(!e);
        check(!file_of(c));
        check(!url_of(c));
        check(!contents_literal_of(c, NULL));
        check_eq(uapi16_contents_object_set_encoding(c, NULL), 0);
        check(!encoding_of(c));
        check_eq(uapi16_contents_object_set_encoded_size(c, UAPI16_SIZE_NONE), 0);
        check_eq(uapi16_contents_object_set_encoded_sha256(c, NULL), 0);
        check_eq(uapi16_contents_object_set_original_size(c, UAPI16_SIZE_NONE), 0);
        check_eq(uapi16_contents_object_set_original_sha256(c, NULL), 0);
        number = 77;
        memset(&read_hash, 0, sizeof(read_hash));
        check_eq(uapi16_contents_object_encoded_size(c, &number), -ENODATA);
        check_eq(uapi16_contents_object_encoded_sha256(c, &read_hash), -ENODATA);
        check_eq(uapi16_contents_object_original_size(c, &number), -ENODATA);
        check_eq(uapi16_contents_object_original_sha256(c, &read_hash), -ENODATA);
        check_eq(number, 77);
        check_eq(read_hash.bytes[0], 0);
        check_eq(uapi16_contents_object_set_http_headers(c, NULL, 0), 0);
        count = 77;
        check_eq(uapi16_contents_object_http_headers(c, &count), 0);
        check_eq(count, 0);
        check_eq(http_header_of(c, 0, &name, &value), -EINVAL);
        check(!name && !value);
        check_eq(uapi16_contents_object_add_http_header(c, "Accept", "*/*"), 0);
        check_eq(uapi16_contents_object_http_headers(c, &count), 0);
        check_eq(count, 1);
        check_eq(uapi16_contents_object_set_file(c, NULL, NULL), 0);
        check_eq(uapi16_contents_object_set_encoding(c, NULL), 0);
        check_eq(uapi16_contents_object_set_encoded_size(c, UAPI16_SIZE_NONE), 0);
        check_eq(uapi16_contents_object_set_original_sha256(c, NULL), 0);

        /* The hash that follows from a contents object stays when the size
         * is set after the contents objects, and the plan of the source
         * checks the data against it. UAPI16_SIZE_NONE takes away the size
         * the object states, and the one that follows stays. */
        check_eq(uapi16_contents_object_new(&whole), 0);
        check_eq(uapi16_contents_object_set_file(whole, "blobs/hello", &e), 0);
        check_eq(uapi16_contents_object_set_original_size(whole, 5), 0);
        check_eq(uapi16_contents_object_set_original_sha256(whole, &hash), 0);
        check_eq(uapi16_file_object_add_contents_object(hashed, &whole), 0);
        check_eq(uapi16_file_object_set_size(hashed, 5), 0);
        memset(&read_hash, 0, sizeof(read_hash));
        check_eq(uapi16_file_object_sha256(hashed, &read_hash), 0);
        check_same(&read_hash, sizeof(read_hash), &hash, sizeof(hash));
        {
                uapi16_source_t s;

                check(first_source(hashed, SOURCE_KINDS, &s));
                check_eq(s.mask & (UAPI16_SOURCE_HAS_STORED_SHA256 | UAPI16_SOURCE_HAS_DATA_SHA256),
                         UAPI16_SOURCE_HAS_STORED_SHA256);
                check_same(&s.stored_sha256, sizeof(s.stored_sha256), &hash, sizeof(hash));
        }
        check_eq(uapi16_file_object_set_size(hashed, UAPI16_SIZE_NONE), 0);
        number = 77;
        check_eq(uapi16_file_object_size(hashed, &number), 0);
        check_eq(number, 5);
        check_stated(hashed, features_none());

        /* Freeing returns NULL, and takes NULL. */
        check(!uapi16_contents_object_free(NULL));
}

/* The first source of the file object `o`, which has one, of any kind. */
static uapi16_source_t source_of(const uapi16_file_object *o) {
        uapi16_source_t source;
        size_t cursor = 0;

        check_eq(uapi16_file_object_next_source(o, UAPI16_ACCEPT_FILE | UAPI16_ACCEPT_URL | UAPI16_ACCEPT_LITERAL,
                                                &cursor, &source, sizeof(source)),
                 1);
        return source;
}

/*
 * A call takes a string or bytes of the object it changes, and copies them
 * before it frees them: the name, the owners, the label, an extended
 * attribute, the target and the strings of the sources of a file object,
 * the file, the URL, the encoding, a header field and the literal of a
 * contents object, and the key and the signature of a signature object.
 */
static void test_own_strings(void) {
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *o = make_object("a");
        _cleanup_(uapi16_contents_object_freep) uapi16_contents_object *c = make_contents("blobs/1");
        _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *s = NULL;
        const char *name = NULL, *value = NULL;
        const void *bytes = NULL;
        size_t size = 77;

        check_eq(uapi16_file_object_set_name(o, name_of(o), NULL), 0);
        check_str(name_of(o), "a");
        check_eq(uapi16_file_object_set_user_name(o, "user"), 0);
        check_eq(uapi16_file_object_set_user_name(o, user_name_of(o)), 0);
        check_str(user_name_of(o), "user");
        check_eq(uapi16_file_object_set_group_name(o, "group"), 0);
        check_eq(uapi16_file_object_set_group_name(o, group_name_of(o)), 0);
        check_str(group_name_of(o), "group");
        check_eq(uapi16_file_object_set_fs_label(o, "label"), 0);
        check_eq(uapi16_file_object_set_fs_label(o, fs_label_of(o)), 0);
        check_str(fs_label_of(o), "label");
        check_eq(uapi16_file_object_set_user_xattrs(o, no_xattrs, 0), 0);
        check_eq(uapi16_file_object_add_user_xattr(o, "k", "value", 5), 0);
        check_eq(user_xattr_of(o, 0, &name, &bytes, &size), 0);
        check_eq(uapi16_file_object_add_user_xattr(o, name, (const char *) bytes + 1, size - 1), 0);
        check_eq(user_xattr_of(o, 0, &name, &bytes, &size), 0);
        check_str(name, "k");
        check_same(bytes, size, "alue", 4);
        check_eq(uapi16_file_object_set_type(o, S_IFLNK), 0);
        check_eq(uapi16_file_object_set_symlink_target(o, "target", 6), 0);
        bytes = symlink_target_of(o, &size);
        check_eq(uapi16_file_object_set_symlink_target(o, (const char *) bytes + 1, size - 1), 0);
        bytes = symlink_target_of(o, &size);
        check_same(bytes, size, "arget", 5);

        check_eq(uapi16_contents_object_set_file(c, file_of(c), NULL), 0);
        check_str(file_of(c), "blobs/1");
        check_eq(uapi16_contents_object_set_url(c, "https://example.com/"), 0);
        check_eq(uapi16_contents_object_set_url(c, url_of(c)), 0);
        check_str(url_of(c), "https://example.com/");
        check_eq(uapi16_contents_object_set_encoding(c, "gzip"), 0);
        check_eq(uapi16_contents_object_set_encoding(c, encoding_of(c)), 0);
        check_str(encoding_of(c), "gzip");
        check_eq(uapi16_contents_object_add_http_header(c, "Accept", "*/*"), 0);
        check_eq(http_header_of(c, 0, &name, &value), 0);
        check_eq(uapi16_contents_object_add_http_header(c, name, value), 0);
        check_eq(http_header_of(c, 1, &name, &value), -EINVAL);
        check_eq(http_header_of(c, 0, &name, &value), 0);
        check_str(name, "Accept");
        check_str(value, "*/*");
        check_eq(uapi16_contents_object_set_literal(c, "literal", 7), 0);
        bytes = contents_literal_of(c, &size);
        check_eq(uapi16_contents_object_set_literal(c, (const char *) bytes + 1, size - 1), 0);
        bytes = contents_literal_of(c, &size);
        check_same(bytes, size, "iteral", 6);

        check_eq(uapi16_signature_object_new("openpgp", &s), 0);
        check_eq(uapi16_signature_object_set_key(s, "key", 3), 0);
        bytes = key_of(s, &size);
        check_eq(uapi16_signature_object_set_key(s, (const char *) bytes + 1, size - 1), 0);
        bytes = key_of(s, &size);
        check_same(bytes, size, "ey", 2);
        check_eq(uapi16_signature_object_set_data(s, "data", 4), 0);
        bytes = signature_data_of(s, &size);
        check_eq(uapi16_signature_object_set_data(s, (const char *) bytes + 1, size - 1), 0);
        bytes = signature_data_of(s, &size);
        check_same(bytes, size, "ata", 3);

        /* The strings of the sources, which go when the contents objects or
         * the name change: those of a file, an encoding and a URL, and the
         * name and the value of a header field. */
        {
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *p = make_object("b");
                _cleanup_(uapi16_contents_object_freep) uapi16_contents_object *at_url = make_contents(NULL);
                uapi16_http_header_t field = { .name = NULL, .value = NULL };
                const char *url;

                check_eq(uapi16_file_object_set_name(p, source_of(p).file, NULL), 0);
                check_str(name_of(p), "b");
                check_eq(set_contents_file(p, "blobs/1", NULL), 0);
                check_eq(uapi16_file_object_set_name(p, source_of(p).file, NULL), 0);
                check_str(name_of(p), "blobs/1");
                check_eq(uapi16_file_object_set_contents(p, NULL, 0), 0);
                check_eq(uapi16_contents_object_set_url(at_url, "https://example.com/x"), 0);
                check_eq(uapi16_contents_object_set_encoding(at_url, "gzip"), 0);
                check_eq(uapi16_contents_object_add_http_header(at_url, "Authorization", "Bearer t"), 0);
                check_eq(uapi16_file_object_add_contents_object(p, &at_url), 0);
                check_eq(uapi16_file_object_set_name(p, source_of(p).encoding, NULL), 0);
                check_str(name_of(p), "gzip");
                check_eq(uapi16_file_object_source_http_header(p, 0, 0, &field), 0);
                check_eq(uapi16_file_object_set_name(p, field.name, NULL), 0);
                check_str(name_of(p), "Authorization");
                check_eq(uapi16_file_object_source_http_header(p, 0, 0, &field), 0);
                check_eq(uapi16_file_object_set_name(p, field.value, NULL), 0);
                check_str(name_of(p), "Bearer t");
                check_eq(uapi16_file_object_set_type(p, S_IFLNK), 0);
                url = source_of(p).url;
                check_eq(uapi16_file_object_set_symlink_target(p, url, strlen(url)), 0);
                bytes = symlink_target_of(p, &size);
                check_same(bytes, size, "https://example.com/x", 21);
        }
}

/* The value of a header field that the tests look for in what is freed. The
 * library overwrites the copies an object keeps, and not the buffers a
 * reader reads the text of a manifest into. So a manifest gives the value
 * with an escape, so that its text doesn't hold it. */
#define SECRET "secret-of-uapi16"
#define SECRET_IN_JSON "s\\u0065cret-of-uapi16"

/* Starts to look at what this thread frees for `marker`, see __wrap_free(). */
static void look_for(const char *marker) {
        freed.marker = marker;
        freed.blocks = freed.marked = 0;
}

/* Stops looking, and checks that blocks were freed, none of them with the
 * marker in it. */
static void check_wiped(void) {
        freed.marker = NULL;
        check(freed.blocks > 0);
        check_eq(freed.marked, 0);
}

/* Stops looking, and checks that no block that was freed had the marker in
 * it, where any was freed at all. */
static void check_unmarked(void) {
        freed.marker = NULL;
        check_eq(freed.marked, 0);
}

/*
 * The value of a header field can carry a credential, so the library
 * overwrites the copies an object keeps with zeroes before their memory is
 * freed: when a field of the name or a list takes its place, when the
 * fields are taken away and when the object is freed, and when a reader
 * fills a file object again, which frees the contents object it lent. A call
 * that adds a field or sets a list makes no copy it frees, also where it
 * fails. That can be seen where the free() of the library is that of the
 * test, as for the static library.
 */
static void test_wiped_values(void) {
        static const char manifest[] = ROOT RS
                "{\"name\":\"a\",\"contents\":[{\"url\":\"https://example.com/a\","
                "\"httpHeaders\":{\"Authorization\":\"Bearer " SECRET_IN_JSON "\"}}]}\n" FILE_OBJECT(
                        "b") TRAILER;
        static const uapi16_http_header_t secret[] = {
                { .name = "Accept", .value = "*/*" },
                { .name = "Authorization", .value = "Bearer " SECRET },
        };
        /* The third of four fields is refused. */
        static const uapi16_http_header_t refused[] = {
                { .name = "Authorization", .value = "Bearer " SECRET },
                { .name = "Accept", .value = "*/*" },
                { .name = "accept", .value = "*/*" },
                { .name = "Range", .value = "bytes=1-" },
        };
        static const uapi16_http_header_t other[] = {
                { .name = "Authorization", .value = "Bearer x" },
        };
        _cleanup_(closep) int fd = manifest_file(manifest);
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *o = NULL;
        uapi16_contents_object *c = make_contents(NULL);
        const uapi16_contents_object *lent = NULL;
        uapi16_http_header_t field;
        const char *value = NULL;
        char *mine;
        int r;

        /* The test sees what it frees itself. */
        look_for(SECRET);
        mine = strdup("Bearer " SECRET);
        check(mine);
        free(mine);
        check_eq(freed.marked, 1);

        /* What the library frees, where it sees that. */
        check_eq(uapi16_contents_object_set_url(c, "https://example.com/a"), 0);
        look_for(SECRET);
        check_eq(uapi16_contents_object_set_url(c, "https://example.com/b"), 0);
        freed.marker = NULL;
        if (freed.blocks == 0) {
                fprintf(stderr, "skipping the wiped values: the library frees past the test\n");
                check(!uapi16_contents_object_free(c));
                return;
        }

        /* A call that fails leaves no copy behind: here one in a child of
         * fork(), with an object of its parent, where the library tells a
         * child. */
        if (wipes_on_fork()) {
                pid_t pid;
                int status;

                fflush(NULL);
                pid = fork();
                check(pid >= 0);
                if (pid == 0) {
                        look_for(SECRET);
                        r = uapi16_contents_object_add_http_header(c, "Authorization", "Bearer " SECRET);
                        check_eq(r, -ECHILD);
                        r = uapi16_contents_object_set_http_headers(c, secret, ELEMENTSOF(secret));
                        check_eq(r, -ECHILD);
                        check_unmarked();
                        _exit(EXIT_SUCCESS);
                }
                check_eq(waitpid(pid, &status, 0), pid);
                check(WIFEXITED(status));
                check_eq(WEXITSTATUS(status), EXIT_SUCCESS);
        }

        /* A field is added, and the object keeps the copy of its value it
         * hands out. A field of the same name, in any case, takes its
         * place. */
        look_for(SECRET);
        check_eq(uapi16_contents_object_add_http_header(c, "Authorization", "Bearer " SECRET), 0);
        check_eq(http_header_of(c, 0, NULL, &value), 0);
        check_unmarked();
        check_str(value, "Bearer " SECRET);
        look_for(SECRET);
        check_eq(uapi16_contents_object_add_http_header(c, "authorization", "Bearer x"), 0);
        check_wiped();
        check_eq(http_header_of(c, 0, NULL, &value), 0);
        check_str(value, "Bearer x");

        /* A list takes the place of the fields, and makes no copy it frees
         * either, also where it fails. */
        look_for(SECRET);
        check_eq(uapi16_contents_object_set_http_headers(c, refused, ELEMENTSOF(refused)), -EINVAL);
        check_unmarked();
        look_for(SECRET);
        check_eq(uapi16_contents_object_set_http_headers(c, secret, ELEMENTSOF(secret)), 0);
        check_eq(http_header_of(c, 1, NULL, &value), 0);
        check_unmarked();
        check_str(value, "Bearer " SECRET);
        look_for(SECRET);
        check_eq(uapi16_contents_object_set_http_headers(c, other, ELEMENTSOF(other)), 0);
        check_wiped();
        check_eq(http_header_of(c, 0, NULL, &value), 0);
        check_str(value, "Bearer x");

        /* The fields are taken away. */
        check_eq(uapi16_contents_object_add_http_header(c, "Authorization", "Bearer " SECRET), 0);
        check_eq(http_header_of(c, 0, NULL, &value), 0);
        look_for(SECRET);
        check_eq(uapi16_contents_object_set_http_headers(c, NULL, 0), 0);
        check_wiped();

        /* The object is freed. */
        check_eq(uapi16_contents_object_add_http_header(c, "Authorization", "Bearer " SECRET), 0);
        check_eq(http_header_of(c, 0, NULL, &value), 0);
        look_for(SECRET);
        check(!uapi16_contents_object_free(c));
        check_wiped();

        /* A reader fills a file object again, and the contents object it
         * lent goes with what it held. The file object hands out the value
         * with its source as well. */
        reader = open_reader(fd);
        check_eq(uapi16_reader_next(reader, &o, NULL), UAPI16_READ_FILE);
        check_eq(uapi16_file_object_contents_object(o, 0, &lent), 0);
        check_eq(http_header_of(lent, 0, NULL, &value), 0);
        check_str(value, "Bearer " SECRET);
        check_eq(uapi16_file_object_source_http_header(o, 0, 0, &field), 0);
        check_str(field.value, "Bearer " SECRET);
        look_for(SECRET);
        check_eq(uapi16_reader_next(reader, &o, NULL), UAPI16_READ_FILE);
        check_wiped();
        check_str(name_of(o), "b");

        /* The contents objects of a file object go: for a list, for none,
         * and with the object. */
        for (int freed = 0; freed < 3; freed++) {
                c = make_contents(NULL);
                check_eq(uapi16_contents_object_set_url(c, "https://example.com/b"), 0);
                check_eq(uapi16_contents_object_add_http_header(c, "Authorization", "Bearer " SECRET), 0);
                check_eq(uapi16_file_object_set_contents(o, &c, 1), 0);
                check_eq(uapi16_file_object_source_http_header(o, 0, 0, &field), 0);
                check_str(field.value, "Bearer " SECRET);
                c = make_contents("blobs/b");
                look_for(SECRET);
                if (freed == 0)
                        check_eq(uapi16_file_object_set_contents(o, &c, 1), 0);
                else if (freed == 1)
                        check_eq(uapi16_file_object_set_contents(o, NULL, 0), 0);
                else
                        o = uapi16_file_object_free(o);
                check_wiped();
                c = uapi16_contents_object_free(c);
        }
}

/* The next source of `o` of the kinds in `accept`, at `*cursor` or after
 * it, in `ret`: 1, or 0 at the end. */
static int next_source(const uapi16_file_object *o, uapi16_accept_flags_t accept, size_t *cursor,
                       uapi16_source_t *ret) {
        return uapi16_file_object_next_source(o, accept, cursor, ret, sizeof(*ret));
}

/* The one source of `o` of the kinds in `accept`, in `ret`. */
static void only_source(const uapi16_file_object *o, uapi16_accept_flags_t accept, uapi16_source_t *ret) {
        uapi16_source_t more;
        size_t cursor = 0;

        check_eq(next_source(o, accept, &cursor, ret), 1);
        check_eq(next_source(o, accept, &cursor, &more), 0);
}

/* The hash of the `size` bytes at `data`, in `ret`. */
static void hash_of(const void *data, size_t size, uapi16_sha256_digest_t *ret) {
        _cleanup_(uapi16_sha256_context_freep) uapi16_sha256_context *s = make_sha256();

        check_eq(uapi16_sha256_context_update(s, data, size), 0);
        check_eq(uapi16_sha256_context_finish(s, ret), 0);
}

/* Checks that `got` and `want` are the same hash. */
static void check_same_hash(const uapi16_sha256_digest_t *got, const uapi16_sha256_digest_t *want) {
        check_eq(memcmp(got, want, sizeof(*want)), 0);
}

/* A file object `name` with the data `size` long, which has the hash of
 * `data` unless that is NULL, and one contents object, `*c`, which it
 * takes. */
static uapi16_file_object *make_with_source(const char *name, uint64_t size, const char *data,
                                            uapi16_contents_object **c) {
        uapi16_file_object *o = make_object(name);
        uapi16_sha256_digest_t hash;

        check_eq(uapi16_file_object_set_size(o, size), 0);
        if (data) {
                hash_of(data, strlen(data), &hash);
                check_eq(uapi16_file_object_set_sha256(o, &hash), 0);
        }
        check_eq(uapi16_file_object_add_contents_object(o, c), 0);
        check(!*c);
        return o;
}

/*
 * The sources of a file object, as a caller in C goes through them: the
 * file of its own name that a regular file without contents objects has,
 * and a contents object each, in the order of the manifest, of the kinds
 * the caller takes, each with what it says of its data, why the caller
 * can't take it, and the plan to take it.
 */
static void test_sources(void) {
        static const char manifest[] = ROOT RS
                "{\"name\":\"a\",\"contents\":[{\"url\":\"https://example.com/a\","
                "\"httpHeaders\":{\"X-A\":\"1\"}}]}\n" RS
                "{\"name\":\"b\",\"type\":\"lnk\",\"contents\":[{\"literal\":\"dG8=\"}]}\n" TRAILER;
        _cleanup_(closep) int fd = manifest_file(manifest);
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *o = make_hello("x");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *d = make_object("d");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *root = make_object("");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *part = NULL, *whole = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *bare = NULL, *encoded = NULL, *read = NULL;
        _cleanup_(uapi16_contents_object_freep) uapi16_contents_object *c = NULL;
        uapi16_sha256_digest_t hello, ll, stored;
        uapi16_http_header_t field = { .name = NULL, .value = NULL };
        uapi16_source_t s, first;
        struct {
                uapi16_source_t source;
                unsigned char more[40];
        } larger;
        unsigned char pattern[sizeof(uapi16_source_t)];
        uapi16_accept_flags_t bit = 77;
        size_t cursor = 0;

        unhex(SHA256_OF_HELLO, &hello);
        hash_of("ll", 2, &ll);
        hash_of("stored", 6, &stored);

        /* A regular file without contents objects has the file of its own
         * name: the implied source, which is read as it is. */
        check_eq(next_source(o, SOURCE_KINDS, &cursor, &s), 1);
        check_eq(cursor, 1);
        check_eq(s.index, 0);
        check_eq(s.kind, UAPI16_SOURCE_KIND_FILE);
        check_eq(s.flags, UAPI16_SOURCE_FLAG_IMPLIED);
        check_eq(s.refused, UAPI16_REFUSED_NONE);
        check_eq(s.mask, UAPI16_SOURCE_HAS_FILE | UAPI16_SOURCE_HAS_STORED_SIZE | UAPI16_SOURCE_HAS_STORED_SHA256 |
                                 UAPI16_SOURCE_HAS_DATA_SIZE);
        check_str(s.file, "x");
        check(!s.url && !s.literal && !s.encoding);
        check_eq(s.offset, 0);
        check_eq(s.stored_offset, 0);
        check_eq(s.stored_size, 5);
        check_same_hash(&s.stored_sha256, &hello);
        check_eq(s.cut_offset, 0);
        check_eq(s.data_size, 5);
        /* There are no more, and the cursor stays where it is. */
        check_eq(next_source(o, SOURCE_KINDS, &cursor, &s), 0);
        check_eq(cursor, 1);
        /* A caller that takes no files gets none. */
        cursor = 0;
        check_eq(next_source(o, UAPI16_ACCEPT_URL | UAPI16_ACCEPT_LITERAL, &cursor, &s), 0);
        check_eq(cursor, 0);
        /* A directory has no file of its name. */
        check_eq(uapi16_file_object_set_type(d, S_IFDIR), 0);
        check_eq(next_source(d, SOURCE_KINDS | UAPI16_ACCEPT_UNVERIFIABLE, &cursor, &s), 0);
        check_eq(cursor, 0);
        /* The root names the directory of the manifest, which is no file,
         * also with a contents object that names no place. */
        check_eq(next_source(root, SOURCE_KINDS, &cursor, &s), 0);
        c = make_contents(NULL);
        check_eq(uapi16_file_object_add_contents_object(root, &c), 0);
        only_source(root, SOURCE_KINDS | UAPI16_ACCEPT_UNVERIFIABLE, &s);
        check_eq(s.kind, UAPI16_SOURCE_KIND_FILE);
        check_eq(s.flags, 0);
        check(!(s.mask & UAPI16_SOURCE_HAS_FILE) && !s.file);
        check_eq(s.refused, UAPI16_REFUSED_NO_FILE);

        /* A contents object each, in their order: all of a file, a URL in
         * an encoding with header fields, a literal and one that names no
         * place, which is the file of the object's own name. */
        c = make_contents("blobs/1");
        check_eq(uapi16_contents_object_set_original_size(c, 5), 0);
        check_eq(uapi16_contents_object_set_original_sha256(c, &hello), 0);
        check_eq(uapi16_file_object_add_contents_object(o, &c), 0);
        check_eq(uapi16_contents_object_new(&c), 0);
        check_eq(uapi16_contents_object_set_url(c, "https://example.com/x"), 0);
        check_eq(uapi16_contents_object_set_encoding(c, "gzip"), 0);
        check_eq(uapi16_contents_object_set_encoded_size(c, 9), 0);
        check_eq(uapi16_contents_object_set_encoded_sha256(c, &stored), 0);
        check_eq(uapi16_contents_object_add_http_header(c, "Authorization", "Bearer t"), 0);
        check_eq(uapi16_contents_object_add_http_header(c, "Accept", "*/*"), 0);
        check_eq(uapi16_file_object_add_contents_object(o, &c), 0);
        check_eq(uapi16_contents_object_new(&c), 0);
        check_eq(uapi16_contents_object_set_literal(c, "hello", 5), 0);
        check_eq(uapi16_file_object_add_contents_object(o, &c), 0);
        c = make_contents(NULL);
        check_eq(uapi16_file_object_add_contents_object(o, &c), 0);
        cursor = 0;
        check_eq(next_source(o, SOURCE_KINDS, &cursor, &first), 1);
        check_eq(cursor, 1);
        check_eq(first.index, 0);
        check_eq(first.kind, UAPI16_SOURCE_KIND_FILE);
        check_eq(first.flags, 0);
        check_str(first.file, "blobs/1");
        check_eq(first.mask & UAPI16_SOURCE_HAS_ORIGINAL_SIZE, UAPI16_SOURCE_HAS_ORIGINAL_SIZE);
        check_eq(first.original_size, 5);
        check_same_hash(&first.original_sha256, &hello);
        /* All of it, whose hash is that of the object, which is checked
         * once. */
        check_eq(first.stored_size, 5);
        check_same_hash(&first.stored_sha256, &hello);
        check(!(first.mask & (UAPI16_SOURCE_HAS_DATA_SHA256 | UAPI16_SOURCE_HAS_DECODED_SIZE)));
        check_eq(next_source(o, SOURCE_KINDS, &cursor, &s), 1);
        check_eq(cursor, 2);
        check_eq(s.index, 1);
        check_eq(s.kind, UAPI16_SOURCE_KIND_URL);
        check_str(s.url, "https://example.com/x");
        check_eq(s.n_http_headers, 2);
        check_str(s.encoding, "gzip");
        /* The caller decodes gzip or refuses it. */
        check_eq(s.refused, UAPI16_REFUSED_ENCODING);
        check_eq(s.stored_offset, 0);
        check_eq(s.stored_size, 9);
        check_same_hash(&s.stored_sha256, &stored);
        check_eq(s.mask & UAPI16_SOURCE_HAS_DECODED_SIZE, 0);
        check_eq(s.cut_offset, 0);
        check_eq(s.data_size, 5);
        check_same_hash(&s.data_sha256, &hello);
        check_eq(next_source(o, SOURCE_KINDS, &cursor, &s), 1);
        check_eq(s.index, 2);
        check_eq(s.kind, UAPI16_SOURCE_KIND_LITERAL);
        check_same(s.literal, s.literal_size, "hello", 5);
        check_eq(s.refused, UAPI16_REFUSED_NONE);
        check_eq(next_source(o, SOURCE_KINDS, &cursor, &s), 1);
        check_eq(s.index, 3);
        check_eq(s.kind, UAPI16_SOURCE_KIND_FILE);
        check_eq(s.flags, 0);
        check_str(s.file, "x");
        check_eq(next_source(o, SOURCE_KINDS, &cursor, &s), 0);
        check_eq(cursor, 4);
        /* The strings of the sources stay until the contents objects
         * change. */
        check_str(first.file, "blobs/1");
        /* A caller that takes gzip takes the URL, and passes over what it
         * doesn't take. */
        cursor = 0;
        check_eq(next_source(o, UAPI16_ACCEPT_URL | UAPI16_ACCEPT_GZIP, &cursor, &s), 1);
        check_eq(s.index, 1);
        check_eq(cursor, 2);
        check_eq(s.refused, UAPI16_REFUSED_NONE);
        check_eq(next_source(o, UAPI16_ACCEPT_URL | UAPI16_ACCEPT_GZIP, &cursor, &s), 0);
        cursor = 2;
        check_eq(next_source(o, UAPI16_ACCEPT_FILE, &cursor, &s), 1);
        check_eq(s.index, 3);

        /* The header fields of the URL, by the number of its source. */
        check_eq(uapi16_file_object_source_http_header(o, 1, 0, &field), 0);
        check_str(field.name, "Authorization");
        check_str(field.value, "Bearer t");
        check_eq(uapi16_file_object_source_http_header(o, 1, 1, &field), 0);
        check_str(field.name, "Accept");
        check_str(field.value, "*/*");
        field = (uapi16_http_header_t) { .name = NULL, .value = NULL };
        check_eq(uapi16_file_object_source_http_header(o, 1, 2, &field), -EINVAL);
        check_eq(uapi16_file_object_source_http_header(o, 0, 0, &field), -EINVAL);
        check_eq(uapi16_file_object_source_http_header(o, 4, 0, &field), -EINVAL);
        check_eq(uapi16_file_object_source_http_header(o, SIZE_MAX, 0, &field), -EINVAL);
        check_eq(uapi16_file_object_source_http_header(o, 1, 0, NULL), -EINVAL);
        check_eq(uapi16_file_object_source_http_header(NULL, 1, 0, &field), -EINVAL);
        check(!field.name && !field.value);

        /* A struct larger than that of the library is cleared past it, and
         * one that is smaller is none. */
        memset(&larger, 0xa5, sizeof(larger));
        cursor = 0;
        check_eq(uapi16_file_object_next_source(o, SOURCE_KINDS, &cursor, &larger.source, sizeof(larger)), 1);
        check_eq(larger.source.index, 0);
        for (size_t i = 0; i < sizeof(larger.more); i++)
                check_eq(larger.more[i], 0);
        check_str(larger.source.file, "blobs/1");
        memset(pattern, 0x5a, sizeof(pattern));
        cursor = 0;
        for (size_t size = 0; size < sizeof(uapi16_source_t); size += sizeof(uapi16_source_t) - 1)
                check_eq(uapi16_file_object_next_source(o, SOURCE_KINDS, &cursor, (uapi16_source_t *) pattern,
                                                        size),
                         -EINVAL);
        /* A call that is not valid stores nothing and moves nothing, and
         * neither does one with a bit that a later library can have, which
         * fails for that after what is not valid. */
        check_eq(uapi16_file_object_next_source(NULL, SOURCE_KINDS, &cursor, &s, sizeof(s)), -EINVAL);
        check_eq(uapi16_file_object_next_source(o, SOURCE_KINDS, NULL, &s, sizeof(s)), -EINVAL);
        check_eq(uapi16_file_object_next_source(o, SOURCE_KINDS, &cursor, NULL, sizeof(s)), -EINVAL);
        check_eq(uapi16_file_object_next_source(o, UAPI16_ACCEPT_FILE | (1 << 8), &cursor,
                                                (uapi16_source_t *) pattern, sizeof(s)),
                 -EOPNOTSUPP);
        check_eq(uapi16_file_object_next_source(o, UINT64_C(1) << 63, &cursor, (uapi16_source_t *) pattern,
                                                sizeof(s)),
                 -EOPNOTSUPP);
        check_eq(uapi16_file_object_next_source(NULL, UINT64_C(1) << 63, &cursor, &s, sizeof(s)), -EINVAL);
        check_eq(uapi16_file_object_next_source(o, UINT64_C(1) << 63, &cursor, (uapi16_source_t *) pattern, 1),
                 -EINVAL);
        check_eq(cursor, 0);
        for (size_t i = 0; i < sizeof(pattern); i++)
                check_eq(pattern[i], 0x5a);

        /* Taking the contents objects away leaves the file of the own name. */
        check_eq(uapi16_file_object_set_contents(o, NULL, 0), 0);
        only_source(o, SOURCE_KINDS, &s);
        check_eq(s.flags, UAPI16_SOURCE_FLAG_IMPLIED);
        check_str(s.file, "x");
        check_eq(uapi16_file_object_set_name(o, "y", NULL), 0);
        only_source(o, SOURCE_KINDS, &s);
        check_str(s.file, "y");

        /* A part of a file with a hash of its own: read just the range,
         * which a caller that can't refuses. */
        c = make_contents("blobs/1");
        check_eq(uapi16_contents_object_set_original_size(c, 5), 0);
        check_eq(uapi16_contents_object_set_offset(c, 2), 0);
        part = make_with_source("part", 2, "ll", &c);
        only_source(part, SOURCE_KINDS, &s);
        check_eq(s.flags, UAPI16_SOURCE_FLAG_RANGE);
        check_eq(s.refused, UAPI16_REFUSED_PART);
        check_eq(s.offset, 2);
        check_eq(s.stored_offset, 2);
        check_eq(s.stored_size, 2);
        check_same_hash(&s.stored_sha256, &ll);
        check_eq(s.mask & UAPI16_SOURCE_HAS_DATA_SHA256, 0);
        only_source(part, SOURCE_KINDS | UAPI16_ACCEPT_CUT, &s);
        check_eq(s.refused, UAPI16_REFUSED_PART);
        only_source(part, SOURCE_KINDS | UAPI16_ACCEPT_RANGE, &s);
        check_eq(s.refused, UAPI16_REFUSED_NONE);
        /* A part with only the hash of all of it: read all of it, check it,
         * and cut the data out. */
        c = make_contents("blobs/1");
        check_eq(uapi16_contents_object_set_original_size(c, 5), 0);
        check_eq(uapi16_contents_object_set_original_sha256(c, &hello), 0);
        check_eq(uapi16_contents_object_set_offset(c, 2), 0);
        whole = make_with_source("whole", 2, NULL, &c);
        only_source(whole, SOURCE_KINDS | UAPI16_ACCEPT_RANGE, &s);
        check_eq(s.flags, UAPI16_SOURCE_FLAG_CUT);
        check_eq(s.refused, UAPI16_REFUSED_PART);
        check_eq(s.stored_offset, 0);
        check_eq(s.stored_size, 5);
        check_same_hash(&s.stored_sha256, &hello);
        check_eq(s.cut_offset, 2);
        check_eq(s.data_size, 2);
        check_eq(s.mask & UAPI16_SOURCE_HAS_DATA_SHA256, 0);
        only_source(whole, SOURCE_KINDS | UAPI16_ACCEPT_CUT, &s);
        check_eq(s.refused, UAPI16_REFUSED_NONE);
        /* No hash at all, which UNVERIFIABLE waives. */
        c = make_contents("blobs/1");
        check_eq(uapi16_contents_object_set_original_size(c, 5), 0);
        check_eq(uapi16_contents_object_set_offset(c, 2), 0);
        bare = make_with_source("bare", 2, NULL, &c);
        only_source(bare, SOURCE_KINDS | UAPI16_ACCEPT_RANGE, &s);
        check_eq(s.refused, UAPI16_REFUSED_UNVERIFIABLE);
        check_eq(s.mask & (UAPI16_SOURCE_HAS_STORED_SHA256 | UAPI16_SOURCE_HAS_DATA_SHA256), 0);
        only_source(bare, SOURCE_KINDS | UAPI16_ACCEPT_UNVERIFIABLE, &s);
        check_eq(s.refused, UAPI16_REFUSED_PART);
        only_source(bare, SOURCE_KINDS | UAPI16_ACCEPT_UNVERIFIABLE | UAPI16_ACCEPT_RANGE, &s);
        check_eq(s.refused, UAPI16_REFUSED_NONE);
        /* An encoded part: read all of it, check it, decode it, check that,
         * cut the data out and check it. A URL of another scheme than http
         * and https comes first. */
        check_eq(uapi16_contents_object_new(&c), 0);
        check_eq(uapi16_contents_object_set_url(c, "ftp://example.com/x"), 0);
        check_eq(uapi16_contents_object_set_encoding(c, "zstd"), 0);
        check_eq(uapi16_contents_object_set_encoded_size(c, 9), 0);
        check_eq(uapi16_contents_object_set_encoded_sha256(c, &stored), 0);
        check_eq(uapi16_contents_object_set_original_size(c, 5), 0);
        check_eq(uapi16_contents_object_set_original_sha256(c, &hello), 0);
        check_eq(uapi16_contents_object_set_offset(c, 2), 0);
        encoded = make_with_source("encoded", 2, "ll", &c);
        only_source(encoded, UAPI16_ACCEPT_URL, &s);
        check_eq(s.refused, UAPI16_REFUSED_URL_SCHEME);
        only_source(encoded, UAPI16_ACCEPT_URL | UAPI16_ACCEPT_URL_OTHER, &s);
        check_eq(s.refused, UAPI16_REFUSED_ENCODING);
        only_source(encoded, UAPI16_ACCEPT_URL | UAPI16_ACCEPT_URL_OTHER | UAPI16_ACCEPT_ZSTD, &s);
        check_eq(s.refused, UAPI16_REFUSED_PART);
        only_source(encoded, UAPI16_ACCEPT_URL | UAPI16_ACCEPT_URL_OTHER | UAPI16_ACCEPT_ZSTD | UAPI16_ACCEPT_CUT,
                    &s);
        check_eq(s.refused, UAPI16_REFUSED_NONE);
        check_eq(s.flags, UAPI16_SOURCE_FLAG_CUT);
        check_eq(s.mask, UAPI16_SOURCE_HAS_URL | UAPI16_SOURCE_HAS_ENCODING | UAPI16_SOURCE_HAS_ENCODED_SIZE |
                                 UAPI16_SOURCE_HAS_ENCODED_SHA256 | UAPI16_SOURCE_HAS_ORIGINAL_SIZE |
                                 UAPI16_SOURCE_HAS_ORIGINAL_SHA256 | UAPI16_SOURCE_HAS_STORED_SIZE |
                                 UAPI16_SOURCE_HAS_STORED_SHA256 | UAPI16_SOURCE_HAS_DECODED_SIZE |
                                 UAPI16_SOURCE_HAS_DECODED_SHA256 | UAPI16_SOURCE_HAS_DATA_SIZE |
                                 UAPI16_SOURCE_HAS_DATA_SHA256);
        check_eq(s.encoded_size, 9);
        check_same_hash(&s.encoded_sha256, &stored);
        check_eq(s.stored_offset, 0);
        check_eq(s.stored_size, 9);
        check_same_hash(&s.stored_sha256, &stored);
        check_eq(s.decoded_size, 5);
        check_same_hash(&s.decoded_sha256, &hello);
        check_eq(s.offset, 2);
        check_eq(s.cut_offset, 2);
        check_eq(s.data_size, 2);
        check_same_hash(&s.data_sha256, &ll);
        /* Data that is not known to be all of its file, which no hash of
         * the data checks: read all of it, check it, and cut the data out,
         * which a caller that can't refuses. So in an encoding. */
        {
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *unsized = NULL, *zipped = NULL;

                c = make_contents("a");
                check_eq(uapi16_contents_object_set_original_sha256(c, &hello), 0);
                unsized = make_with_source("unsized", 2, NULL, &c);
                only_source(unsized, SOURCE_KINDS | UAPI16_ACCEPT_RANGE, &s);
                check_eq(s.flags, UAPI16_SOURCE_FLAG_CUT);
                check_eq(s.refused, UAPI16_REFUSED_PART);
                check_eq(s.mask & (UAPI16_SOURCE_HAS_STORED_SIZE | UAPI16_SOURCE_HAS_DATA_SHA256), 0);
                check_same_hash(&s.stored_sha256, &hello);
                check_eq(s.cut_offset, 0);
                check_eq(s.data_size, 2);
                only_source(unsized, SOURCE_KINDS | UAPI16_ACCEPT_CUT, &s);
                check_eq(s.refused, UAPI16_REFUSED_NONE);
                c = make_contents("a");
                check_eq(uapi16_contents_object_set_encoding(c, "gzip"), 0);
                check_eq(uapi16_contents_object_set_original_sha256(c, &hello), 0);
                zipped = make_with_source("zipped", 2, NULL, &c);
                only_source(zipped, SOURCE_KINDS | UAPI16_ACCEPT_GZIP | UAPI16_ACCEPT_RANGE, &s);
                check_eq(s.flags, UAPI16_SOURCE_FLAG_CUT);
                check_eq(s.refused, UAPI16_REFUSED_PART);
                check_same_hash(&s.decoded_sha256, &hello);
                check_eq(s.data_size, 2);
                only_source(zipped, SOURCE_KINDS | UAPI16_ACCEPT_GZIP | UAPI16_ACCEPT_CUT, &s);
                check_eq(s.refused, UAPI16_REFUSED_NONE);
        }
        /* A part of a literal needs no range: the caller has all of it. */
        {
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *carried = NULL;

                check_eq(uapi16_contents_object_new(&c), 0);
                check_eq(uapi16_contents_object_set_literal(c, "hello", 5), 0);
                check_eq(uapi16_contents_object_set_offset(c, 2), 0);
                carried = make_with_source("carried", 2, NULL, &c);
                only_source(carried, SOURCE_KINDS, &s);
                check_eq(s.flags, UAPI16_SOURCE_FLAG_RANGE);
                check_eq(s.refused, UAPI16_REFUSED_NONE);
                check_eq(s.stored_offset, 2);
                check_eq(s.stored_size, 2);
                check_same(s.literal, s.literal_size, "hello", 5);
                /* A size that reaches past the end of the literal makes it
                 * too short for the plan, which nothing waives. A reader
                 * refuses such a literal. */
                check_eq(uapi16_file_object_set_size(carried, 4), 0);
                only_source(carried, SOURCE_KINDS | UAPI16_ACCEPT_RANGE | UAPI16_ACCEPT_CUT, &s);
                check_eq(s.refused, UAPI16_REFUSED_SHORT_LITERAL);
                check_eq(s.stored_offset, 2);
                check_eq(s.stored_size, 4);
                check_eq(uapi16_file_object_set_size(carried, 3), 0);
                only_source(carried, SOURCE_KINDS, &s);
                check_eq(s.refused, UAPI16_REFUSED_NONE);
        }
        /* A scheme is http or https in any case. */
        {
                static const char *const urls[] = { "HTTP://example.com/x", "Https://example.com/x" };

                for (size_t i = 0; i < ELEMENTSOF(urls); i++) {
                        _cleanup_(uapi16_file_object_freep) uapi16_file_object *fetched = NULL;

                        check_eq(uapi16_contents_object_new(&c), 0);
                        check_eq(uapi16_contents_object_set_url(c, urls[i]), 0);
                        fetched = make_with_source("fetched", 5, "hello", &c);
                        only_source(fetched, UAPI16_ACCEPT_URL, &s);
                        check_str(s.url, urls[i]);
                        check_eq(s.refused, UAPI16_REFUSED_NONE);
                }
        }
        /* The strings of the sources go with the contents objects they were
         * made of, and a change of the type changes none of them: a
         * symbolic link that loses its target with its feature and becomes
         * a regular file has the file of its own name then. */
        {
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *link = make_link("link", "target");

                only_source(link, SOURCE_KINDS, &s);
                check_eq(s.kind, UAPI16_SOURCE_KIND_LITERAL);
                check_eq(retain_features(link, FEATURES(UAPI16_FEATURE_MODE)), 0);
                check_eq(uapi16_file_object_set_type(link, S_IFREG), 0);
                only_source(link, SOURCE_KINDS | UAPI16_ACCEPT_UNVERIFIABLE, &s);
                check_eq(s.kind, UAPI16_SOURCE_KIND_FILE);
                check(s.mask & UAPI16_SOURCE_HAS_FILE);
                check_str(s.file, "link");
        }

        /* Objects a reader read, the one it fills again among them. */
        reader = open_reader(fd);
        check_eq(uapi16_reader_next(reader, &read, NULL), UAPI16_READ_FILE);
        cursor = 0;
        check_eq(next_source(read, SOURCE_KINDS, &cursor, &s), 1);
        check_str(s.url, "https://example.com/a");
        check_eq(s.refused, UAPI16_REFUSED_UNVERIFIABLE);
        check_eq(uapi16_file_object_source_http_header(read, 0, 0, &field), 0);
        check_str(field.name, "X-A");
        check_str(field.value, "1");
        check_eq(uapi16_reader_next(reader, &read, NULL), UAPI16_READ_FILE);
        only_source(read, SOURCE_KINDS, &s);
        check_eq(s.kind, UAPI16_SOURCE_KIND_LITERAL);
        check_same(s.literal, s.literal_size, "to", 2);
        check_eq(s.refused, UAPI16_REFUSED_NONE);
        check_eq(uapi16_file_object_source_http_header(read, 0, 0, &field), -EINVAL);
        check_ends(reader);

        /* The bits of the content codings, whatever the case of their
         * names. */
        check_eq(uapi16_accept_from_encoding("gzip", &bit), 0);
        check_eq(bit, UAPI16_ACCEPT_GZIP);
        check_eq(uapi16_accept_from_encoding("GZip", &bit), 0);
        check_eq(bit, UAPI16_ACCEPT_GZIP);
        check_eq(uapi16_accept_from_encoding("deflate", &bit), 0);
        check_eq(bit, UAPI16_ACCEPT_DEFLATE);
        check_eq(uapi16_accept_from_encoding("br", &bit), 0);
        check_eq(bit, UAPI16_ACCEPT_BR);
        check_eq(uapi16_accept_from_encoding("zstd", &bit), 0);
        check_eq(bit, UAPI16_ACCEPT_ZSTD);
        check_eq(uapi16_accept_from_encoding("compress", &bit), 0);
        check_eq(bit, UAPI16_ACCEPT_COMPRESS);
        check_eq(uapi16_accept_from_encoding("dcb", &bit), 0);
        check_eq(bit, UAPI16_ACCEPT_DCB);
        check_eq(uapi16_accept_from_encoding("dcz", &bit), 0);
        check_eq(bit, UAPI16_ACCEPT_DCZ);
        bit = 77;
        check_eq(uapi16_accept_from_encoding("xz", &bit), -ENODATA);
        check_eq(uapi16_accept_from_encoding("identity", &bit), -ENODATA);
        check_eq(uapi16_accept_from_encoding("", &bit), -ENODATA);
        check_eq(uapi16_accept_from_encoding("\xff", &bit), -EINVAL);
        check_eq(uapi16_accept_from_encoding(NULL, &bit), -EINVAL);
        check_eq(uapi16_accept_from_encoding("gzip", NULL), -EINVAL);
        check_eq(bit, 77);

        /* The names of the refusals, which never change. */
        check_str(uapi16_refused_name(UAPI16_REFUSED_NONE), "none");
        check_str(uapi16_refused_name(UAPI16_REFUSED_URL_SCHEME), "urlScheme");
        check_str(uapi16_refused_name(UAPI16_REFUSED_IDENTITY_ENCODING), "identityEncoding");
        check_str(uapi16_refused_name(UAPI16_REFUSED_NO_FILE), "noFile");
        check_str(uapi16_refused_name(UAPI16_REFUSED_ENCODING), "encoding");
        check_str(uapi16_refused_name(UAPI16_REFUSED_CLIENT_HEADER_FIELD), "clientHeaderField");
        check_str(uapi16_refused_name(UAPI16_REFUSED_UNVERIFIABLE), "unverifiable");
        check_str(uapi16_refused_name(UAPI16_REFUSED_PART), "part");
        check_str(uapi16_refused_name(UAPI16_REFUSED_SHORT_LITERAL), "shortLiteral");
        check_str(uapi16_refused_name((uapi16_refused_t) 9), "unknown");
        check_str(uapi16_refused_name((uapi16_refused_t) UINT64_MAX), "unknown");
}

/* The part of a manifest that its signature objects sign, with what a reader
 * passes over in it, which is signed as well: the root with whitespace in
 * front of its text, a file object with whitespace behind its text, and an
 * object of a media type nobody knows. */
#define HASHED_ROOT RS " \n{\"mediaType\":\"" UAPI16_MANIFEST_MEDIA_TYPE "\",\"order\":\"codepoint\"}\n"
#define HASHED HASHED_ROOT RS "{\"name\":\"a\"} \r\n" RS "{\"mediaType\":\"application/x-other\"}\n"

/* Reads the manifest `reader` reads to its end, passing over its
 * signature objects. */
static void read_to_the_end(uapi16_reader *reader) {
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *o = NULL;
        int r;

        while ((r = uapi16_reader_next(reader, &o, NULL)) != UAPI16_READ_END)
                check(r > 0);
}

/* Checks that the callback of a reader of the manifest `text` gets all of
 * its signed part, `signed_part`, from a file, from a pipe and from memory,
 * and nothing behind it: the same bytes whether the signature objects are
 * read or passed over, and the same hash. */
static void check_signed_part(const char *text, const char *signed_part, const uapi16_sha256_digest_t *expected) {
        _cleanup_(closep) int from_file = manifest_file(text), from_pipe = manifest_pipe(text);
        const int fds[] = { from_file, from_pipe, -1 };
        _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *signature = NULL;

        for (size_t i = 0; i < ELEMENTSOF(fds); i++) {
                _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL, *hashing = NULL;
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *o = NULL;
                _cleanup_(uapi16_sha256_context_freep) uapi16_sha256_context *sha = make_sha256();
                struct pieces taken = { .size = 0 };
                uapi16_sha256_digest_t hash;
                int r;

                if (fds[i] >= 0)
                        check_eq(uapi16_reader_open(fds[i], &reader, NULL), 0);
                else
                        check_eq(uapi16_reader_open_memory(text, strlen(text), &reader, NULL), 0);
                check_eq(uapi16_reader_set_signed_part_fn(reader, keep_piece, &taken), 0);
                /* Making the reader hands over nothing. */
                check_eq(taken.count, 0);
                read_root(reader);
                while ((r = uapi16_reader_next(reader, &o, NULL)) == UAPI16_READ_FILE)
                        ;
                check(r == UAPI16_READ_SIGNATURES_BEGIN || r == UAPI16_READ_END);
                /* It has all of the signed part by now. */
                check_same(taken.bytes, taken.size, signed_part, strlen(signed_part));
                if (r == UAPI16_READ_SIGNATURES_BEGIN && fds[i] == from_pipe) {
                        while (uapi16_reader_next_signature(reader, &signature, NULL) == UAPI16_READ_SIGNATURE)
                                ;
                } else {
                        read_to_the_end(reader);
                }
                check_same(taken.bytes, taken.size, signed_part, strlen(signed_part));

                /* The hash of what a callback gets is that of the bytes. */
                if (fds[i] >= 0)
                        continue;
                check_eq(uapi16_reader_open_memory(text, strlen(text), &hashing, NULL), 0);
                check_eq(uapi16_reader_set_signed_part_fn(hashing, hash_piece, sha), 0);
                read_to_the_end(hashing);
                check_eq(uapi16_sha256_context_finish(sha, &hash), 0);
                check_same(&hash, sizeof(hash), expected, sizeof(*expected));
        }
}

/*
 * The signed part of a manifest, which the callback of a reader gets: all
 * that comes before the record separator of the first signature object, or
 * of the trailer where there is none, from the first byte on, with the
 * whitespace around the text of a record and objects of other media types.
 * It gets each byte once, also from a pipe that does not block and has
 * nothing before every byte, and nothing behind the signed part, also where
 * the manifest is broken behind it. A reader refuses an empty record, a
 * record of nothing but whitespace or of nothing at all, and the callback
 * has the records before it. A callback that fails ends the reader with
 * its errno, or EIO for one that says that nothing was lost and for a
 * number that is no errno, and the manifest never ends after that.
 */
/* A record of a media type that is no part of a manifest, which a reader
 * passes over. */
#define OTHER_RECORD RS "{\"mediaType\":\"application/x-other\"}\n"

static void test_signed_part(void) {
        static const char hashed[] = HASHED;
        _cleanup_(uapi16_sha256_context_freep) uapi16_sha256_context *s = make_sha256();
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *file = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        uapi16_sha256_digest_t expected;
        int ends[2];

        check_eq(uapi16_sha256_context_update(s, hashed, strlen(hashed)), 0);
        check_eq(uapi16_sha256_context_finish(s, &expected), 0);

        /* With two signature objects, and without any. */
        check_signed_part(HASHED SIGNATURE_OBJECT("openpgp") SIGNATURE_OBJECT("pkcs7") TRAILER, hashed, &expected);
        check_signed_part(HASHED TRAILER, hashed, &expected);
        /* Records of another media type behind the signed part, between
         * the signature objects and behind them, are no part of it. */
        check_signed_part(HASHED SIGNATURE_OBJECT("pkcs7") OTHER_RECORD SIGNATURE_OBJECT("openpgp") OTHER_RECORD TRAILER,
                          hashed, &expected);

        /* Without the trailer, and with data behind it: the reader fails,
         * and the callback had all of the signed part all the same. */
        {
                _cleanup_(closep) int cut = manifest_file(HASHED SIGNATURE_OBJECT("openpgp"));
                _cleanup_(closep) int behind = manifest_file(HASHED TRAILER RS);
                struct pieces taken = { .size = 0 };

                check_eq(uapi16_reader_open(cut, &reader, NULL), 0);
                check_eq(uapi16_reader_set_signed_part_fn(reader, keep_piece, &taken), 0);
                read_root(reader);
                check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_FILE);
                check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_SIGNATURES_BEGIN);
                check_broken(uapi16_reader_next(reader, &file, &e), &e, "noTrailer");
                check_same(taken.bytes, taken.size, hashed, strlen(hashed));
                reader = uapi16_reader_free(reader);
                taken = (struct pieces) { .size = 0 };
                check_eq(uapi16_reader_open(behind, &reader, NULL), 0);
                check_eq(uapi16_reader_set_signed_part_fn(reader, keep_piece, &taken), 0);
                read_root(reader);
                check_eq(uapi16_reader_next(reader, &file, &e), UAPI16_READ_FILE);
                check_broken(uapi16_reader_next(reader, &file, &e), &e, "dataAfterTrailer");
                check_same(taken.bytes, taken.size, hashed, strlen(hashed));
                reader = uapi16_reader_free(reader);
        }

        /* An empty record, of nothing but whitespace or of nothing at all,
         * in front of the root, in front of the first signature object or
         * the trailer, and between signature objects: the reader refuses
         * it as the record that the next object would have been, and the
         * callback has what came before it of the signed part. */
        {
                static const struct {
                        const char *text;
                        uint64_t record;
                        bool after_root;
                } empty[] = {
                        { RS HASHED TRAILER, 0, false },
                        { HASHED RS "\n" TRAILER, 3, true },
                        { HASHED RS " \t\r\n" SIGNATURE_OBJECT("pkcs7") TRAILER, 3, true },
                        { HASHED SIGNATURE_OBJECT("pkcs7") RS SIGNATURE_OBJECT("openpgp") TRAILER, 4, true },
                };
                _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *signature = NULL;
                char message[64];
                int r;

                for (size_t i = 0; i < ELEMENTSOF(empty); i++) {
                        struct pieces taken = { .size = 0 };

                        check_eq(uapi16_reader_open_memory(empty[i].text, strlen(empty[i].text), &reader, NULL), 0);
                        check_eq(uapi16_reader_set_signed_part_fn(reader, keep_piece, &taken), 0);
                        while ((r = uapi16_reader_next(reader, &file, &e)) == UAPI16_READ_ROOT ||
                               r == UAPI16_READ_FILE)
                                ;
                        if (r == UAPI16_READ_SIGNATURES_BEGIN)
                                while ((r = uapi16_reader_next_signature(reader, &signature, &e)) ==
                                       UAPI16_READ_SIGNATURE)
                                        ;
                        check_eq(uapi16_error_manifest_problem(e), UAPI16_MANIFEST_PROBLEM_EMPTY_RECORD);
                        snprintf(message, sizeof(message), "manifest record %" PRIu64 ": the record is empty",
                                 empty[i].record);
                        check_str(uapi16_error_message(e), message);
                        check_record(e, empty[i].record);
                        check_refused(r, &e, "emptyRecord", NULL, NULL);
                        check_same(taken.bytes, taken.size, hashed, empty[i].after_root ? strlen(hashed) : 0);
                        reader = uapi16_reader_free(reader);
                }
        }

        /* A pipe that does not block and has nothing before each byte, the
         * first one too. No byte goes to the callback twice, or before the
         * record it belongs to is whole. */
        {
                static const char text[] = HASHED SIGNATURE_OBJECT("pkcs7") TRAILER;
                _cleanup_(closep) int from = -1, into = -1;
                struct pieces taken = { .size = 0 };
                size_t whole = 0;
                int r = 0;

                check_eq(pipe2(ends, O_CLOEXEC | O_NONBLOCK), 0);
                from = ends[0];
                into = ends[1];
                check_eq(uapi16_reader_open(from, &reader, NULL), 0);
                check_eq(uapi16_reader_set_signed_part_fn(reader, keep_piece, &taken), 0);
                for (size_t i = 0; i < strlen(text); i++) {
                        check_eq(uapi16_reader_next(reader, &file, NULL), -EAGAIN);
                        check_eq(write(into, text + i, 1), 1);
                        /* What the callback has is the start of the signed
                         * part, and grows by whole pieces. */
                        check(taken.size <= strlen(hashed));
                        check(memcmp(taken.bytes, hashed, taken.size) == 0);
                        check(taken.size >= whole);
                        whole = taken.size;
                        while ((r = uapi16_reader_next(reader, &file, NULL)) > 0 && r != UAPI16_READ_SIGNATURES_BEGIN)
                                ;
                        if (r == UAPI16_READ_SIGNATURES_BEGIN)
                                break;
                }
                check_eq(r, UAPI16_READ_SIGNATURES_BEGIN);
                check_same(taken.bytes, taken.size, hashed, strlen(hashed));
                reader = uapi16_reader_free(reader);
        }

        /* With a pointer for an error, -EAGAIN before every byte stores none,
         * from uapi16_reader_next() and from
         * uapi16_reader_next_signature(), so the loop passes the same
         * pointer to NULL every time. */
        {
                static const char text[] = HASHED SIGNATURE_OBJECT("pkcs7") OTHER_RECORD
                        SIGNATURE_OBJECT("openpgp") TRAILER;
                _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *signature = NULL;
                _cleanup_(closep) int from = -1, into = -1;
                size_t again = 0, signatures = 0;
                bool in_signatures = false;
                int r = 0;

                check_eq(pipe2(ends, O_CLOEXEC | O_NONBLOCK), 0);
                from = ends[0];
                into = ends[1];
                check_eq(uapi16_reader_open(from, &reader, &e), 0);
                for (size_t i = 0; i <= strlen(text); i++) {
                        for (;;) {
                                r = in_signatures ? uapi16_reader_next_signature(reader, &signature, &e)
                                                  : uapi16_reader_next(reader, &file, &e);
                                check(!e);
                                if (r == -EAGAIN || r == UAPI16_READ_END)
                                        break;
                                check(r > 0);
                                in_signatures = in_signatures || r == UAPI16_READ_SIGNATURES_BEGIN;
                                signatures += r == UAPI16_READ_SIGNATURE;
                        }
                        if (i == strlen(text))
                                break;
                        check_eq(r, -EAGAIN);
                        again++;
                        check_eq(write(into, text + i, 1), 1);
                }
                /* The end of the input ends the manifest. */
                check_eq(r, -EAGAIN);
                check_eq(close(into), 0);
                into = -1;
                check_eq(uapi16_reader_next_signature(reader, &signature, &e), UAPI16_READ_END);
                check(!e);
                check_eq(again, strlen(text));
                check_eq(signatures, 2);
                reader = uapi16_reader_free(reader);
        }

        /* The root takes the pieces 1 and 2, "a" 3 and 4, and the object of
         * another media type at the end of the signed part 5 and 6. A
         * callback that fails at each, with an errno that passes through or
         * one that is taken as EIO, ends the reader there. */
        {
                static const struct {
                        size_t fail_at, before;
                } at[] = { { 1, 0 }, { 2, 0 }, { 3, 1 }, { 6, 2 } };
                static const struct {
                        int returns, error;
                } returned[] = {
                        { -EPERM, EPERM }, { -EAGAIN, EIO }, { -EWOULDBLOCK, EIO }, { -EINTR, EIO }, { -4096, EIO },
                        { INT_MIN, EIO },
                };
                static const char text[] = HASHED TRAILER;

                for (size_t i = 0; i < ELEMENTSOF(at); i++) {
                        for (size_t j = 0; j < ELEMENTSOF(returned); j++) {
                                struct pieces taken = { .fail_at = at[i].fail_at, .returns = returned[j].returns };
                                _cleanup_(freep) char *failed = NULL;
                                uint64_t record = NO_RECORD;
                                char eio_message[64], named[32];
                                int r;

                                check_eq(uapi16_reader_open_memory(text, strlen(text), &reader, NULL), 0);
                                check_eq(uapi16_reader_set_signed_part_fn(reader, keep_piece, &taken), 0);
                                for (size_t k = 0; k < at[i].before; k++)
                                        check(uapi16_reader_next(reader, &file, NULL) > 0);
                                r = uapi16_reader_next(reader, &file, &e);
                                check_eq(r, -returned[j].error);
                                check_eq(uapi16_error_kind(e), UAPI16_ERROR_CALLBACK);
                                check_eq(uapi16_error_errno(e), returned[j].error);
                                if (returned[j].error == EIO) {
                                        snprintf(eio_message, sizeof(eio_message),
                                                 "the callback returned %d, which is taken as EIO",
                                                 returned[j].returns);
                                        check(strstr(uapi16_error_message(e), eio_message));
                                }
                                /* Every later read says what failed, about
                                 * the same record, which it names first. */
                                check_eq(uapi16_error_record_number(e, &record), 0);
                                snprintf(named, sizeof(named), "manifest record %" PRIu64 ": ", record);
                                check(!strncmp(uapi16_error_message(e), named, strlen(named)));
                                failed = strdup(uapi16_error_message(e) + strlen(named));
                                check(failed);
                                e = uapi16_error_free(e);
                                check_eq(taken.count, at[i].fail_at);
                                for (int again = 0; again < 2; again++) {
                                        uapi16_signature_object *none = NULL;

                                        r = uapi16_reader_next(reader, &file, &e);
                                        check_read_ended(r, &e, record, NULL, failed);
                                        r = uapi16_reader_next_signature(reader, &none, &e);
                                        check_read_ended(r, &e, record, NULL, failed);
                                        check(!none);
                                }
                                check_eq(taken.count, at[i].fail_at);
                                reader = uapi16_reader_free(reader);
                        }
                }
        }
        check(!e);
}

/* The callback of the signed part comes through a setter, on a reader and a
 * manifest writer alike: not NULL, once, and before the object acts, as a
 * signer or a caller that hashes needs all of the signed part, so not once
 * it read or wrote its signed part, ended or finished. A manifest writer
 * with one writes for a signer, also where it writes the signed part in its
 * finish. */
static void test_signed_part_setters(void) {
        _cleanup_(closep) int plain = manifest_file(ROOT FILE_OBJECT("a") TRAILER);
        _cleanup_(closep) int broken = manifest_file(RS "{\n");
        _cleanup_(closep) int fd = scratch_file();
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *a = make_object("a");
        _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *report = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        uapi16_file_object *object = NULL;
        uapi16_reader *reader = NULL;
        uapi16_manifest_writer *m = NULL;
        struct pieces taken = { .size = 0 }, failing = { .fail_at = 1, .returns = -EPERM };
        int r;

        /* A reader. */
        check_eq(uapi16_reader_set_signed_part_fn(NULL, keep_piece, &taken), -EINVAL);
        check_eq(uapi16_reader_open(plain, &reader, NULL), 0);
        check_eq(uapi16_reader_set_signed_part_fn(reader, NULL, &taken), -EINVAL);
        check_eq(uapi16_reader_set_signed_part_fn(reader, keep_piece, &taken), 0);
        check_eq(uapi16_reader_set_signed_part_fn(reader, keep_piece, &taken), -EINVAL);
        check_eq(uapi16_reader_next(reader, &object, NULL), UAPI16_READ_ROOT);
        check_eq(uapi16_reader_set_signed_part_fn(reader, keep_piece, &taken), -EINVAL);
        do
                r = uapi16_reader_next(reader, &object, NULL);
        while (r > 0);
        check_eq(r, UAPI16_READ_END);
        check(taken.count > 0);
        check_eq(uapi16_reader_set_signed_part_fn(reader, keep_piece, &taken), -EINVAL);
        reader = uapi16_reader_free(reader);
        check_eq(uapi16_reader_open(broken, &reader, NULL), 0);
        check(uapi16_reader_next(reader, &object, NULL) < 0);
        check_eq(uapi16_reader_set_signed_part_fn(reader, keep_piece, &taken), -EINVAL);
        reader = uapi16_reader_free(reader);
        object = uapi16_file_object_free(object);

        /* A manifest writer, whose callback gets the signed part in its
         * finish where uapi16_manifest_writer_finish_signed_part() never
         * came, and which writes for a signer then. */
        check_eq(uapi16_manifest_writer_set_signed_part_fn(NULL, keep_piece, &taken), -EINVAL);
        for (int unsigned_finish = 0; unsigned_finish < 2; unsigned_finish++) {
                empty(fd);
                taken.count = taken.size = 0;
                check_eq(uapi16_manifest_writer_open(o, fd, &m, NULL), 0);
                check_eq(uapi16_manifest_writer_add_object(m, a, NULL), 0);
                check_eq(uapi16_manifest_writer_set_signed_part_fn(m, NULL, &taken), -EINVAL);
                check_eq(uapi16_manifest_writer_set_signed_part_fn(m, keep_piece, &taken), 0);
                check_eq(uapi16_manifest_writer_set_signed_part_fn(m, keep_piece, &taken), -EINVAL);
                if (unsigned_finish) {
                        check_eq(uapi16_manifest_writer_finish_unsigned(m, &report, NULL), 0);
                        report = uapi16_manifest_report_free(report);
                } else {
                        r = uapi16_manifest_writer_finish(m, NULL, &e);
                        check_error(r, e, UAPI16_ERROR_UNSIGNED, ENOKEY, NULL, 0);
                        e = uapi16_error_free(e);
                }
                check(taken.count > 0);
                m = uapi16_manifest_writer_free(m);
        }

        /* Behind its signed part, once it finished, and once a callback
         * ended it, a manifest writer takes none. */
        empty(fd);
        check_eq(uapi16_manifest_writer_open(o, fd, &m, NULL), 0);
        check_eq(uapi16_manifest_writer_add_object(m, a, NULL), 0);
        check_eq(uapi16_manifest_writer_finish_signed_part(m, NULL, NULL), 0);
        check_eq(uapi16_manifest_writer_set_signed_part_fn(m, keep_piece, &taken), -EINVAL);
        check_eq(uapi16_manifest_writer_finish_unsigned(m, NULL, NULL), 0);
        check_eq(uapi16_manifest_writer_set_signed_part_fn(m, keep_piece, &taken), -ESTALE);
        m = uapi16_manifest_writer_free(m);
        empty(fd);
        check_eq(uapi16_manifest_writer_open(o, fd, &m, NULL), 0);
        check_eq(uapi16_manifest_writer_add_object(m, a, NULL), 0);
        check_eq(uapi16_manifest_writer_set_signed_part_fn(m, keep_piece, &failing), 0);
        check(uapi16_manifest_writer_finish_signed_part(m, NULL, NULL) < 0);
        check_eq(uapi16_manifest_writer_set_signed_part_fn(m, keep_piece, &taken), -ESTALE);
        m = uapi16_manifest_writer_free(m);
}

/* The callback of the signed part of a writer of records comes through a
 * setter, as those of a reader and a manifest writer do, see
 * test_signed_part_setters(): not NULL, once, before the writer began, also
 * behind a signed part, and not on one that ended or finished. A writer
 * with one writes for a signer. */
static void test_writer_signed_part_setter(void) {
        _cleanup_(closep) int fd = scratch_file(), full = open("/dev/full", O_WRONLY | O_CLOEXEC);
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        uapi16_writer *w = NULL;
        struct pieces taken = { .size = 0 };
        int r;

        check_eq(uapi16_writer_set_signed_part_fn(NULL, keep_piece, &taken), -EINVAL);
        check_eq(uapi16_writer_open(fd, &w, NULL), 0);
        check_eq(uapi16_writer_set_signed_part_fn(w, NULL, &taken), -EINVAL);
        check_eq(uapi16_writer_set_signed_part_fn(w, keep_piece, &taken), 0);
        check_eq(uapi16_writer_set_signed_part_fn(w, keep_piece, &taken), -EINVAL);
        check_misuse(uapi16_writer_begin_signatures(w, &e), &e, EINVAL);
        check_eq(uapi16_writer_begin(w, NULL, NULL), 0);
        check(taken.count > 0);
        r = uapi16_writer_finish(w, &e);
        check_error(r, e, UAPI16_ERROR_UNSIGNED, ENOKEY, NULL, 0);
        e = uapi16_error_free(e);
        w = uapi16_writer_free(w);
        empty(fd);
        check_eq(uapi16_writer_open(fd, &w, NULL), 0);
        check_eq(uapi16_writer_begin(w, NULL, NULL), 0);
        check_eq(uapi16_writer_set_signed_part_fn(w, keep_piece, &taken), -EINVAL);
        check_eq(uapi16_writer_finish(w, NULL), 0);
        check_eq(uapi16_writer_set_signed_part_fn(w, keep_piece, &taken), -ESTALE);
        w = uapi16_writer_free(w);

        /* Behind a signed part, and once a write ended it, a writer takes
         * none either. */
        empty(fd);
        check_eq(uapi16_writer_open(fd, &w, NULL), 0);
        check_eq(uapi16_writer_begin_signatures(w, NULL), 0);
        check_eq(uapi16_writer_set_signed_part_fn(w, keep_piece, &taken), -EINVAL);
        w = uapi16_writer_free(w);
        check(full >= 0);
        check_eq(uapi16_writer_open(full, &w, NULL), 0);
        check(uapi16_writer_begin(w, NULL, NULL) < 0);
        check_eq(uapi16_writer_set_signed_part_fn(w, keep_piece, &taken), -ESTALE);
        w = uapi16_writer_free(w);
}

/* UAPI16_READ_ROOT stores nothing: an object of the caller in
 * `*ret_object` stays as it is, and the next file object fills it again. */
static void test_read_root(void) {
        _cleanup_(closep) int fd = manifest_file(ROOT FILE_OBJECT("a") TRAILER);
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *mine = make_hello("mine");
        const uapi16_file_object *kept = mine;
        uint64_t size = 0;

        check_eq(uapi16_reader_open(fd, &reader, NULL), 0);
        check_eq(uapi16_reader_next(reader, &mine, NULL), UAPI16_READ_ROOT);
        check(mine == kept);
        check_str(name_of(mine), "mine");
        check_eq(uapi16_file_object_size(mine, &size), 0);
        check_eq(size, 5);
        check_eq(uapi16_reader_next(reader, &mine, NULL), UAPI16_READ_FILE);
        check(mine == kept);
        check_str(name_of(mine), "a");
        check_eq(uapi16_file_object_size(mine, &size), -ENODATA);
        check_eq(uapi16_reader_next(reader, &mine, NULL), UAPI16_READ_END);
        check(mine == kept);
}

/* Reads what the fed reader `reader` has, from where it stopped: the root
 * and the file objects, then the signature objects, where `in_signatures`
 * says that those come now. Counts the objects in `count`. Returns 1 at the
 * end of the manifest, 0 where the reader needs more, which stores no
 * error, or a negative errno. */
static int read_fed(uapi16_reader *reader, bool *in_signatures, size_t *count) {
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *o = NULL;
        _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *signature = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        int r;

        while (!*in_signatures) {
                r = uapi16_reader_next(reader, &o, &e);
                if (r == -EAGAIN) {
                        check(!e);
                        return 0;
                }
                if (r < 0)
                        return r;
                if (r == UAPI16_READ_END)
                        return 1;
                if (r == UAPI16_READ_SIGNATURES_BEGIN)
                        *in_signatures = true;
                else
                        (*count)++;
        }
        for (;;) {
                r = uapi16_reader_next_signature(reader, &signature, &e);
                if (r == -EAGAIN) {
                        check(!e);
                        return 0;
                }
                if (r < 0)
                        return r;
                if (r == UAPI16_READ_END)
                        return 1;
                (*count)++;
        }
}

/* Feeds the fed reader `reader` the bytes `text`, `size` at a time, and
 * reads what it has after each piece. Then it says that the input ended.
 * Returns what read_fed() returned last, and the count of the objects in
 * `count`. */
static int feed_in_pieces(uapi16_reader *reader, const char *text, size_t size, size_t *count) {
        bool in_signatures = false;
        size_t taken;
        int r = 0;

        for (size_t at = 0; at < strlen(text);) {
                size_t left = strlen(text) - at;

                check_eq(uapi16_reader_feed(reader, text + at, left < size ? left : size, &taken, NULL), 0);
                check(taken > 0 && taken <= size);
                at += taken;
                r = read_fed(reader, &in_signatures, count);
                if (r != 0)
                        return r;
        }
        check_eq(uapi16_reader_feed_end(reader), 0);
        return read_fed(reader, &in_signatures, count);
}

/*
 * A reader of uapi16_reader_new(), which its caller feeds as the callbacks
 * of a download would: in pieces of every size, with -EAGAIN and no error
 * where it needs more, and the signed part to its callback. It ends the
 * manifest only after uapi16_reader_feed_end(). It takes no bytes once that
 * came or a read failed, and a reader with an input of its own takes none.
 * A manifest whose input ends inside a record is truncated, and nothing
 * may follow the trailer.
 */
static void test_fed(void) {
        static const char text[] = HASHED SIGNATURE_OBJECT("pkcs7") TRAILER;
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        uapi16_error *e = NULL;
        size_t taken = 77, count;

        for (size_t size = 1; size <= strlen(text); size++) {
                struct pieces got = { .size = 0 };

                count = 0;
                check_eq(uapi16_reader_new(&reader), 0);
                check_eq(uapi16_reader_set_signed_part_fn(reader, keep_piece, &got), 0);
                check_eq(feed_in_pieces(reader, text, size, &count), 1);
                /* The root, "a" and the signature object. */
                check_eq(count, 3);
                check_same(got.bytes, got.size, HASHED, strlen(HASHED));
                check_eq(uapi16_reader_feed(reader, RS, 1, &taken, NULL), -EINVAL);
                check_eq(uapi16_reader_feed_end(reader), 0);
                reader = uapi16_reader_free(reader);
        }

        /* What it takes ends with the record it reads, and it takes none
         * after that until it needs more. */
        check_eq(uapi16_reader_new(&reader), 0);
        check_eq(uapi16_reader_feed(reader, text, strlen(text), &taken, NULL), 0);
        check_eq(taken, 1);
        check_eq(uapi16_reader_feed(reader, text + 1, strlen(text) - 1, &taken, NULL), 0);
        check_eq(taken, 0);
        check_eq(uapi16_reader_next(reader, &(uapi16_file_object *) { NULL }, NULL), -EAGAIN);
        check_eq(uapi16_reader_feed(reader, text + 1, strlen(text) - 1, &taken, NULL), 0);
        check_eq(taken, strlen(HASHED_ROOT));
        reader = uapi16_reader_free(reader);

        /* An input that ends inside a record, one that ends before the
         * trailer, and one with a record behind the trailer. Every later
         * read says what failed, about the record that failed. */
        {
                /* The first two fail once the input ended, which a feed
                 * after them fails for first, and the third one while it is
                 * fed, which every feed after it fails for. */
                static const struct {
                        const char *text;
                        bool input_ended;
                        uint64_t record;
                        const char *message;
                } broken[] = {
                        { HASHED "\x1e{\"mediaType\":\"application/vnd.uapi.16.trail", true, 3,
                          "the record is not valid JSON: EOF while parsing a string at byte 43" },
                        { HASHED, true, NO_RECORD, SAID_NO_TRAILER },
                        { HASHED TRAILER RS, false, 4, "data follows the trailer object" },
                };

                for (size_t i = 0; i < ELEMENTSOF(broken); i++) {
                        _cleanup_(uapi16_file_object_freep) uapi16_file_object *o = NULL;
                        _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *signature = NULL;
                        int r;

                        count = 0;
                        check_eq(uapi16_reader_new(&reader), 0);
                        check_eq(feed_in_pieces(reader, broken[i].text, 7, &count), -EBADMSG);
                        r = uapi16_reader_next(reader, &o, &e);
                        check_read_ended(r, &e, broken[i].record, NULL, broken[i].message);
                        r = uapi16_reader_next_signature(reader, &signature, &e);
                        check_read_ended(r, &e, broken[i].record, NULL, broken[i].message);
                        /* A reader whose read failed takes nothing more. */
                        r = uapi16_reader_feed(reader, RS, 1, &taken, &e);
                        if (broken[i].input_ended)
                                check_misuse(r, &e, EINVAL);
                        else
                                check_read_ended(r, &e, broken[i].record, NULL, broken[i].message);
                        check(!o && !signature);
                        reader = uapi16_reader_free(reader);
                }
        }

        /* What is not valid, which stores an error as every failure does. */
        check_eq(uapi16_reader_new(NULL), -EINVAL);
        check_eq(uapi16_reader_new(&reader), 0);
        taken = 77;
        check_misuse(uapi16_reader_feed(NULL, RS, 1, &taken, &e), &e, EINVAL);
        check_misuse(uapi16_reader_feed(reader, RS, 1, NULL, &e), &e, EINVAL);
        check_misuse(uapi16_reader_feed(reader, NULL, 1, &taken, &e), &e, EINVAL);
        check_eq(taken, 77);
        check_eq(uapi16_reader_feed(reader, NULL, 0, &taken, &e), 0);
        check_eq(taken, 0);
        check_eq(uapi16_reader_feed_end(NULL), -EINVAL);
        reader = uapi16_reader_free(reader);
        check_eq(uapi16_reader_open_memory(text, strlen(text), &reader, NULL), 0);
        check_misuse(uapi16_reader_feed(reader, RS, 1, &taken, &e), &e, EINVAL);
        check_eq(uapi16_reader_feed_end(reader), -EINVAL);
        reader = uapi16_reader_free(reader);
        check(!e);

        /* Records of another media type behind the signed part go to no
         * callback, also where they come in pieces. */
        {
                static const char other[] = HASHED SIGNATURE_OBJECT("pkcs7") OTHER_RECORD
                        SIGNATURE_OBJECT("openpgp") OTHER_RECORD TRAILER;

                for (size_t size = 1; size <= strlen(other); size++) {
                        struct pieces got = { .size = 0 };

                        count = 0;
                        check_eq(uapi16_reader_new(&reader), 0);
                        check_eq(uapi16_reader_set_signed_part_fn(reader, keep_piece, &got), 0);
                        check_eq(feed_in_pieces(reader, other, size, &count), 1);
                        /* The root, "a" and the signature objects. */
                        check_eq(count, 4);
                        check_same(got.bytes, got.size, HASHED, strlen(HASHED));
                        reader = uapi16_reader_free(reader);
                }
        }
}

/* What a writer of records with a new root and without a callback writes
 * of the root, and of `file` after it, unless that is NULL. */
static char *written_by(const uapi16_file_object *file, size_t *ret_size) {
        _cleanup_(closep) int fd = scratch_file();
        _cleanup_(uapi16_writer_freep) uapi16_writer *w = begin_records(NULL, fd);

        if (file)
                check_eq(uapi16_writer_write_file(w, file, NULL), 0);
        return read_all(fd, ret_size);
}

/*
 * The callback of a writer of records gets the records of the signed part
 * as they go out, each whole and in one piece: the root from
 * uapi16_writer_begin() and each file object from uapi16_writer_write_file(),
 * and no signature object and no trailer. So it has what is on the descriptor
 * before the first signature object, in a manifest of the root alone as
 * well, and a reader hands its callback the same bytes. A callback that
 * fails ends the writer as a write that fails does: at the root, where
 * there is no writer then, and at a file object, whose record is on the
 * descriptor all the same. It is not called again after that, also where
 * it returned -EINTR.
 */
static void test_written_signed_part(void) {
        static const struct {
                int returns, error;
        } returned[] = {
                { -EPERM, EPERM }, { -EAGAIN, EIO }, { -EWOULDBLOCK, EIO }, { -EINTR, EIO }, { -4096, EIO },
                { INT_MIN, EIO },
        };
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *a = make_hello("a");
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *b = make_hello("b");
        _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *signature = NULL;
        _cleanup_(uapi16_writer_freep) uapi16_writer *w = NULL;
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *object = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        _cleanup_(closep) int fd = scratch_file();
        _cleanup_(freep) char *root = NULL, *with_a = NULL;
        size_t root_size, with_a_size;

        check_eq(uapi16_signature_object_new("pkcs7", &signature), 0);
        root = written_by(NULL, &root_size);
        with_a = written_by(a, &with_a_size);

        for (size_t files = 0; files <= 2; files += 2) {
                _cleanup_(freep) char *signed_part = NULL, *whole = NULL;
                struct pieces taken = { .size = 0 }, read = { .size = 0 };
                size_t size, whole_size;
                int r;

                empty(fd);
                check_eq(new_and_begin(fd, NULL, keep_piece, &taken, &w, &e), 0);
                check_same(taken.bytes, taken.size, root, root_size);
                if (files > 0) {
                        check_eq(uapi16_writer_write_file(w, a, &e), 0);
                        check_eq(uapi16_writer_write_file(w, b, &e), 0);
                }
                check_eq(taken.count, 1 + files);
                signed_part = read_all(fd, &size);
                check_same(taken.bytes, taken.size, signed_part, size);
                check_eq(uapi16_writer_write_signature(w, signature, &e), 0);
                check_eq(uapi16_writer_finish(w, &e), 0);
                check_eq(taken.count, 1 + files);
                check_same(taken.bytes, taken.size, signed_part, size);
                w = uapi16_writer_free(w);

                whole = read_all(fd, &whole_size);
                check_eq(uapi16_reader_open_memory(whole, whole_size, &reader, NULL), 0);
                check_eq(uapi16_reader_set_signed_part_fn(reader, keep_piece, &read), 0);
                while ((r = uapi16_reader_next(reader, &object, NULL)) > 0 && r != UAPI16_READ_SIGNATURES_BEGIN)
                        ;
                check_eq(r, UAPI16_READ_SIGNATURES_BEGIN);
                check_same(read.bytes, read.size, signed_part, size);
                reader = uapi16_reader_free(reader);
        }

        for (size_t j = 0; j < ELEMENTSOF(returned); j++) {
                struct pieces taken = { .fail_at = 1, .returns = returned[j].returns };
                _cleanup_(freep) char *data = NULL;
                size_t size;
                int r;

                /* At the root: no writer, and the root is there. */
                empty(fd);
                r = new_and_begin(fd, NULL, keep_piece, &taken, &w, &e);
                check_error(r, e, UAPI16_ERROR_CALLBACK, returned[j].error, NULL, CHECK_RECORD);
                check_record(e, 0);
                e = uapi16_error_free(e);
                check(!w);
                check_eq(taken.count, 1);
                data = read_all(fd, &size);
                check_same(data, size, root, root_size);
                free(data);
                data = NULL;

                /* At the file object "a": its record is there, and the
                 * writer takes nothing more, nor does its callback. The
                 * errors are about "a". */
                taken = (struct pieces) { .fail_at = 2, .returns = returned[j].returns };
                empty(fd);
                check_eq(new_and_begin(fd, NULL, keep_piece, &taken, &w, &e), 0);
                r = uapi16_writer_write_file(w, a, &e);
                check_error(r, e, UAPI16_ERROR_CALLBACK, returned[j].error, "a", CHECK_RECORD);
                check_record(e, 1);
                e = uapi16_error_free(e);
                check_eq(taken.count, 2);
                data = read_all(fd, &size);
                check_same(data, size, with_a, with_a_size);
                for (int again = 0; again < 2; again++) {
                        check_write_ended(uapi16_writer_write_file(w, b, &e), &e, 1, "a", NULL);
                        check_write_ended(uapi16_writer_write_signature(w, signature, &e), &e, 1, "a", NULL);
                        check_write_ended(uapi16_writer_finish(w, &e), &e, 1, "a", NULL);
                }
                check_eq(taken.count, 2);
                w = uapi16_writer_free(w);
        }
        check(!e);
}

/* What the callback of a second signer has: the descriptor it copies the
 * signed part to, and the hash of the signed part. */
struct copy {
        int fd;
        uapi16_sha256_context *sha;
};

/* A callback that writes every piece to the descriptor of the struct copy
 * at `userdata`, and takes it into its hash. */
static int copy_piece(const void *data, size_t size, void *userdata) {
        struct copy *c = userdata;
        ssize_t n = write(c->fd, data, size);

        if (n < 0)
                return -errno;
        if ((size_t) n != size)
                return -EIO;
        return uapi16_sha256_context_update(c->sha, data, size);
}

/* Copies the manifest `text` to `out` as a second signer does, and adds the
 * signature object of the mechanism "openpgp" with the hash of the signed
 * part as its data. Returns what the reader or the writer failed with. */
static int sign_again(const char *text, int out, uapi16_sha256_digest_t *ret_digest, uapi16_error **e) {
        _cleanup_(closep) int in = manifest_file(text);
        _cleanup_(uapi16_sha256_context_freep) uapi16_sha256_context *sha = make_sha256();
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_writer_freep) uapi16_writer *w = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *o = NULL;
        _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *signature = NULL, *mine = NULL;
        struct copy c = { .fd = out, .sha = sha };
        int r;

        check_eq(uapi16_reader_open(in, &reader, e), 0);
        check_eq(uapi16_reader_set_signed_part_fn(reader, copy_piece, &c), 0);
        while ((r = uapi16_reader_next(reader, &o, e)) == UAPI16_READ_ROOT || r == UAPI16_READ_FILE)
                ;
        if (r < 0)
                return r;
        check_eq(new_behind(out, &w, e), 0);
        if (r == UAPI16_READ_SIGNATURES_BEGIN)
                while ((r = uapi16_reader_next_signature(reader, &signature, e)) == UAPI16_READ_SIGNATURE)
                        check_eq(uapi16_writer_write_signature(w, signature, e), 0);
        if (r < 0)
                return r;
        /* The reader read the trailer: the manifest is whole, and only now
         * does the signer sign. */
        check_eq(r, UAPI16_READ_END);
        check_eq(uapi16_sha256_context_finish(sha, ret_digest), 0);
        check_eq(uapi16_signature_object_new("openpgp", &mine), 0);
        check_eq(uapi16_signature_object_set_data(mine, ret_digest->bytes, sizeof(ret_digest->bytes)), 0);
        check_eq(uapi16_writer_write_signature(w, mine, e), 0);
        return uapi16_writer_finish(w, e);
}

/*
 * A second signer copies a manifest with the callback of its reader, then
 * the signature objects it read with a writer of
 * uapi16_writer_begin_signatures(), and adds its own: the copy has the same
 * signed part, both signature objects, and the second one signs the bytes
 * that the callback of a reader of the copy gets. So does a signer of a
 * manifest without signature objects. A manifest that is cut fails before
 * the signer signs. The writer takes no file object, and its errors name no
 * record.
 */
static void test_second_signer(void) {
        static const char signed_part[] = ROOT FILE_OBJECT("a");
        static const char *texts[] = {
                ROOT FILE_OBJECT("a") SIGNATURE_OBJECT("pkcs7") TRAILER,
                ROOT FILE_OBJECT("a") TRAILER,
        };
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *b = make_object("b");
        _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *pkcs7 = NULL;
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_writer_freep) uapi16_writer *w = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        _cleanup_(closep) int out = scratch_file();
        uapi16_sha256_digest_t digest;
        uint64_t record = 77;

        for (size_t i = 0; i < ELEMENTSOF(texts); i++) {
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *o = NULL;
                _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *signature = NULL;
                _cleanup_(freep) char *copy = NULL;
                struct pieces read = { .size = 0 };
                const char *mechanism;
                const void *data;
                size_t size, data_size, signatures = 0;
                int r;

                empty(out);
                check_eq(sign_again(texts[i], out, &digest, &e), 0);
                check(!e);
                copy = read_all(out, &size);
                check_eq(uapi16_reader_open_memory(copy, size, &reader, NULL), 0);
                check_eq(uapi16_reader_set_signed_part_fn(reader, keep_piece, &read), 0);
                while ((r = uapi16_reader_next(reader, &o, NULL)) == UAPI16_READ_ROOT || r == UAPI16_READ_FILE)
                        ;
                check_eq(r, UAPI16_READ_SIGNATURES_BEGIN);
                check_same(read.bytes, read.size, signed_part, strlen(signed_part));
                while ((r = uapi16_reader_next_signature(reader, &signature, NULL)) == UAPI16_READ_SIGNATURE) {
                        signatures++;
                        check_eq(uapi16_signature_object_mechanism(signature, &mechanism), 0);
                        if (i == 0 && signatures == 1) {
                                check_str(mechanism, "pkcs7");
                                continue;
                        }
                        check_str(mechanism, "openpgp");
                        check_eq(uapi16_signature_object_data(signature, &data, &data_size), 0);
                        check_same(data, data_size, digest.bytes, sizeof(digest.bytes));
                }
                check_eq(r, UAPI16_READ_END);
                check_eq(signatures, i == 0 ? 2 : 1);
                reader = uapi16_reader_free(reader);
        }

        /* Cut, the copy is what came, without a trailer, and the signer did
         * not sign. */
        {
                static const char cut[] = ROOT FILE_OBJECT("a") SIGNATURE_OBJECT("pkcs7");
                _cleanup_(freep) char *copy = NULL;
                size_t size;

                empty(out);
                check_broken(sign_again(cut, out, &digest, &e), &e, "noTrailer");
                copy = read_all(out, &size);
                check_same(copy, size, cut, strlen(cut));
        }

        /* A file object is refused as one after a signature object, the
         * writer goes on, and nothing names a record. */
        empty(out);
        check_eq(new_behind(out, &w, &e), 0);
        check_eq(size_of(out), 0);
        {
                int r = uapi16_writer_write_file(w, b, &e);

                check_eq(uapi16_error_record_number(e, &record), -ENODATA);
                check_eq(record, 77);
                check_refused(r, &e, "fileAfterSignature", "b", NULL);
        }
        check_eq(uapi16_signature_object_new("pkcs7", &pkcs7), 0);
        check_eq(uapi16_writer_write_signature(w, pkcs7, &e), 0);
        check_eq(uapi16_writer_finish(w, &e), 0);
        w = uapi16_writer_free(w);
        {
                _cleanup_(freep) char *written = NULL;
                size_t size;

                written = read_all(out, &size);
                check_same(written, size, SIGNATURE_OBJECT("pkcs7") TRAILER,
                           strlen(SIGNATURE_OBJECT("pkcs7") TRAILER));
        }

        check_misuse(new_behind(-1, &w, &e), &e, EBADF);
        check_misuse(new_behind(out, NULL, &e), &e, EINVAL);
        check_eq(new_behind(out, NULL, NULL), -EINVAL);
        check(!w && !e);
}

/* Checks that the reports `a` and `b` say the same. */
static void check_same_report(const uapi16_manifest_report *a, const uapi16_manifest_report *b) {
        check_eq(files_of(a), files_of(b));
        check_eq(directories_of(a), directories_of(b));
        check_eq(others_of(a), others_of(b));
        check_eq(bytes_of(a), bytes_of(b));
        check_eq(entries_omitted_of(a), entries_omitted_of(b));
        check_eq(fields_omitted_of(a), fields_omitted_of(b));
}

/* A sorting writer for the options `o` that writes to `fd`, which took the
 * object `before`, the tree `tree` and the object `after`. */
static uapi16_manifest_writer *open_walked(const uapi16_manifest_options *o, int fd, int tree,
                                           const uapi16_file_object *before, const uapi16_file_object *after) {
        uapi16_manifest_writer *w = NULL;

        check_eq(uapi16_manifest_writer_open(o, fd, &w, NULL), 0);
        check_eq(uapi16_manifest_writer_add_object(w, before, NULL), 0);
        check_eq(uapi16_manifest_writer_add_tree(w, tree, UAPI16_ADD_NONE, NULL), 0);
        check_eq(uapi16_manifest_writer_add_object(w, after, NULL), 0);
        return w;
}

/*
 * A sorting writer that signs. uapi16_manifest_writer_add_tree() walks a
 * tree once, with adds before and after it, and
 * uapi16_manifest_writer_finish_signed_part() writes the signed part, hands it
 * to its callback in pieces no larger than a record, and reports what the
 * manifest lists. The signature objects of
 * uapi16_manifest_writer_add_signature() come behind it, each once, and
 * uapi16_manifest_writer_finish() writes them and the trailer, with the same
 * report. A reader hands its callback the same signed part. The calls come
 * in their order, and a call out of it fails with -EINVAL and changes
 * nothing. A second uapi16_manifest_writer_finish_signed_part() returns what
 * the first one did, also where that failed, which finishes the writer with
 * its error. A walk that fails ends the writer, and a new file never gets
 * its name then.
 */
static void test_signing_writer(void) {
        _cleanup_(closep) int tree = make_tree("signing"), out = make_dir(tmp_fd, "signing-out");
        _cleanup_(closep) int fd = scratch_file(), plain = scratch_file();
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *w = NULL;
        _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *expected = NULL, *report = NULL,
                                                                       *again = NULL, *finished = NULL,
                                                                       *finished_too = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *before = make_hello("before"),
                                                               *after = make_hello("zzz"), *other = NULL;
        _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *pkcs7 = NULL, *large = NULL;
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *o_read = NULL;
        _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *s_read = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        _cleanup_(freep) char *whole = NULL, *data = NULL;
        struct pieces taken = { .size = 0 }, read = { .size = 0 };
        static uint8_t big[UAPI16_RECORD_SIZE_MAX];
        size_t whole_size, size, count, signatures = 0;
        uint64_t record;
        int r;

        check_eq(uapi16_signature_object_new("pkcs7", &pkcs7), 0);
        check_eq(uapi16_signature_object_new("x", &large), 0);
        check_eq(uapi16_signature_object_set_data(large, big, sizeof(big)), 0);

        /* The manifest without signature objects. */
        w = open_walked(o, plain, tree, before, after);
        check_eq(uapi16_manifest_writer_finish(w, &expected, NULL), 0);
        w = uapi16_manifest_writer_free(w);
        whole = read_all(plain, &whole_size);

        w = open_walked(o, fd, tree, before, after);
        /* One walk, which the writer of the crate holds the writer to, and
         * no signature object before the signed part. */
        r = uapi16_manifest_writer_add_tree(w, tree, UAPI16_ADD_NONE, &e);
        check_str(uapi16_error_message(e), "the writer walked a tree already, and takes one walk");
        check_misuse(r, &e, EINVAL);
        check_misuse(uapi16_manifest_writer_add_signature(w, pkcs7, &e), &e, EINVAL);
        check_eq(size_of(fd), 0);
        check_eq(uapi16_manifest_writer_set_signed_part_fn(w, keep_piece, &taken), 0);
        check_eq(uapi16_manifest_writer_finish_signed_part(w, &report, &e), 0);
        check_same_report(report, expected);
        data = read_all(fd, &size);
        check_same(data, size, whole, whole_size - strlen(TRAILER));
        check_same(taken.bytes, taken.size, data, size);
        /* No add after the signed part, and the second call is the first
         * one's, without the callback. */
        check_misuse(uapi16_manifest_writer_add_object(w, before, &e), &e, EINVAL);
        check_misuse(uapi16_manifest_writer_add_tree(w, tree, UAPI16_ADD_NONE, &e), &e, EINVAL);
        check_eq(uapi16_manifest_writer_set_signed_part_fn(w, keep_piece, &taken), -EINVAL);
        count = taken.count;
        check_eq(uapi16_manifest_writer_finish_signed_part(w, &again, &e), 0);
        check_eq(taken.count, count);
        check(again && again != report);
        check_same_report(again, expected);
        /* Each signature object once, and none whose record is too large,
         * which names the record it would have been: the one after the
         * signature object. */
        check_eq(uapi16_manifest_writer_add_signature(w, pkcs7, &e), 0);
        check_eq(uapi16_manifest_writer_add_signature(w, pkcs7, &e), 0);
        r = uapi16_manifest_writer_add_signature(w, large, &e);
        check_eq(r, -E2BIG);
        check_eq(uapi16_error_kind(e), UAPI16_ERROR_TOO_LARGE);
        check_str(problem_name(e), "recordTooLarge");
        check_eq(uapi16_error_record_number(e, &record), 0);
        e = uapi16_error_free(e);
        check_eq(uapi16_manifest_writer_finish(w, &finished, &e), 0);
        check_same_report(finished, expected);
        check_ended(uapi16_manifest_writer_add_signature(w, pkcs7, &e), &e);
        w = uapi16_manifest_writer_free(w);

        check_eq(lseek(fd, 0, SEEK_SET), 0);
        check_eq(uapi16_reader_open(fd, &reader, NULL), 0);
        check_eq(uapi16_reader_set_signed_part_fn(reader, keep_piece, &read), 0);
        while ((r = uapi16_reader_next(reader, &o_read, NULL)) == UAPI16_READ_ROOT || r == UAPI16_READ_FILE)
                ;
        check_eq(r, UAPI16_READ_SIGNATURES_BEGIN);
        check_same(read.bytes, read.size, taken.bytes, taken.size);
        /* The signature object is the record after the signed part. */
        check_eq(record, 1 + files_of(expected) + directories_of(expected) + others_of(expected));
        while ((r = uapi16_reader_next_signature(reader, &s_read, NULL)) == UAPI16_READ_SIGNATURE) {
                check_str(mechanism_of(s_read), "pkcs7");
                signatures++;
        }
        check_eq(r, UAPI16_READ_END);
        check_eq(signatures, 1);
        reader = uapi16_reader_free(reader);

        /* A manifest of the root alone: the signed part is the root, which
         * the callback gets, which is on the descriptor, and which the
         * callback of a reader gets. */
        {
                _cleanup_(freep) char *root = NULL;
                struct pieces written = { .size = 0 }, root_read = { .size = 0 };
                size_t root_size;

                empty(fd);
                check_eq(uapi16_manifest_writer_open(o, fd, &w, NULL), 0);
                check_eq(uapi16_manifest_writer_set_signed_part_fn(w, keep_piece, &written), 0);
                check_eq(uapi16_manifest_writer_finish_signed_part(w, NULL, &e), 0);
                root = read_all(fd, &root_size);
                check_same(root, root_size, ROOT, strlen(ROOT));
                check_same(written.bytes, written.size, root, root_size);
                check_eq(uapi16_manifest_writer_finish_unsigned(w, NULL, &e), 0);
                w = uapi16_manifest_writer_free(w);
                check_eq(lseek(fd, 0, SEEK_SET), 0);
                check_eq(uapi16_reader_open(fd, &reader, NULL), 0);
                check_eq(uapi16_reader_set_signed_part_fn(reader, keep_piece, &root_read), 0);
                read_to_the_end(reader);
                check_same(root_read.bytes, root_read.size, root, root_size);
                reader = uapi16_reader_free(reader);
        }

        /* A callback that fails finishes the writer with its error, which a
         * second call and the finish return. */
        {
                struct pieces failing = { .fail_at = 1, .returns = -EPERM };
                uapi16_manifest_report *none = NULL;

                empty(fd);
                check_eq(uapi16_manifest_writer_open(o, fd, &w, NULL), 0);
                check_eq(uapi16_manifest_writer_add_object(w, before, NULL), 0);
                check_eq(uapi16_manifest_writer_set_signed_part_fn(w, keep_piece, &failing), 0);
                for (int i = 0; i < 2; i++) {
                        r = uapi16_manifest_writer_finish_signed_part(w, &none, &e);
                        check_error(r, e, UAPI16_ERROR_CALLBACK, EPERM, NULL, 0);
                        e = uapi16_error_free(e);
                        check_eq(failing.count, 1);
                }
                r = uapi16_manifest_writer_finish(w, &none, &e);
                check_error(r, e, UAPI16_ERROR_CALLBACK, EPERM, NULL, 0);
                e = uapi16_error_free(e);
                check(!none);
                check_ended(uapi16_manifest_writer_add_object(w, after, &e), &e);
                check_ended(uapi16_manifest_writer_add_tree(w, tree, UAPI16_ADD_NONE, &e), &e);
                check_ended(uapi16_manifest_writer_add_signature(w, pkcs7, &e), &e);
                w = uapi16_manifest_writer_free(w);
        }

        /* Two files of one name fail at the end of the signed part, as at
         * the finish. */
        check_eq(uapi16_file_object_new("before", &other, NULL), 0);
        check_eq(uapi16_manifest_writer_open(o, fd, &w, NULL), 0);
        check_eq(uapi16_manifest_writer_add_object(w, before, NULL), 0);
        check_eq(uapi16_manifest_writer_add_object(w, other, NULL), 0);
        r = uapi16_manifest_writer_finish_signed_part(w, NULL, &e);
        check_eq(r, -EEXIST);
        check_eq(uapi16_error_kind(e), UAPI16_ERROR_DUPLICATE);
        e = uapi16_error_free(e);
        check_eq(uapi16_manifest_writer_finish(w, NULL, &e), -EEXIST);
        check_eq(uapi16_error_kind(e), UAPI16_ERROR_DUPLICATE);
        e = uapi16_error_free(e);
        w = uapi16_manifest_writer_free(w);

        /* A top that is not a directory fails before the walk, and the
         * writer is as it was: it keeps what was added, and walks a tree
         * after that. */
        check_eq(uapi16_manifest_writer_create_at(o, out, "m", &w, NULL), 0);
        check_eq(uapi16_manifest_writer_add_object(w, before, NULL), 0);
        r = uapi16_manifest_writer_add_tree(w, null_fd, UAPI16_ADD_NONE, &e);
        check_error(r, e, UAPI16_ERROR_NOT_DIRECTORY, ENOTDIR, "", 0);
        e = uapi16_error_free(e);
        check_eq(uapi16_manifest_writer_add_tree(w, tree, UAPI16_ADD_NONE, &e), 0);
        check_eq(uapi16_manifest_writer_add_object(w, after, &e), 0);
        check_eq(uapi16_manifest_writer_finish(w, &finished_too, &e), 0);
        check_same_report(finished_too, expected);
        w = uapi16_manifest_writer_free(w);
        check_eq(faccessat(out, "m", F_OK, AT_SYMLINK_NOFOLLOW), 0);

        /* A walk that fails ends the writer, here at a name that a
         * manifest can't hold, and its new file never gets its name. */
        {
                _cleanup_(closep) int unwritable = make_dir(tmp_fd, "signing-unwritable");
                _cleanup_(closep) int named = openat(unwritable, "a\001b", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC,
                                                     0644);

                if (named < 0) {
                        fprintf(stderr, "skipping a walk that fails at a name: %m\n");
                } else {
                        check_eq(uapi16_manifest_writer_create_at(o, out, "failed", &w, NULL), 0);
                        check_eq(uapi16_manifest_writer_add_object(w, before, NULL), 0);
                        check(uapi16_manifest_writer_add_tree(w, unwritable, UAPI16_ADD_NONE, &e) < 0);
                        e = uapi16_error_free(e);
                        check_ended(uapi16_manifest_writer_add_object(w, after, &e), &e);
                        check_ended(uapi16_manifest_writer_add_tree(w, tree, UAPI16_ADD_NONE, &e), &e);
                        check_ended(uapi16_manifest_writer_finish_signed_part(w, NULL, &e), &e);
                        check_eq(uapi16_manifest_writer_set_signed_part_fn(w, keep_piece, &taken), -ESTALE);
                        check_ended(uapi16_manifest_writer_add_signature(w, pkcs7, &e), &e);
                        check_ended(uapi16_manifest_writer_finish(w, NULL, &e), &e);
                        w = uapi16_manifest_writer_free(w);
                        check_eq(faccessat(out, "failed", F_OK, AT_SYMLINK_NOFOLLOW), -1);
                        check_eq(errno, ENOENT);
                }
        }

        /* What is missing or unknown. */
        check_misuse(uapi16_manifest_writer_add_tree(NULL, tree, UAPI16_ADD_NONE, &e), &e, EINVAL);
        check_misuse(uapi16_manifest_writer_finish_signed_part(NULL, NULL, &e), &e, EINVAL);
        check_misuse(uapi16_manifest_writer_add_signature(NULL, pkcs7, &e), &e, EINVAL);
        check_eq(uapi16_manifest_writer_add_tree(NULL, tree, UAPI16_ADD_NONE, NULL), -EINVAL);
        check_eq(uapi16_manifest_writer_finish_signed_part(NULL, NULL, NULL), -EINVAL);
        check_eq(uapi16_manifest_writer_add_signature(NULL, pkcs7, NULL), -EINVAL);
        check_eq(uapi16_manifest_writer_open(o, fd, &w, NULL), 0);
        check_misuse(uapi16_manifest_writer_add_tree(w, -1, UAPI16_ADD_NONE, &e), &e, EBADF);
        check_misuse(uapi16_manifest_writer_add_tree(w, tree, UINT64_C(1) << 63, &e), &e, EOPNOTSUPP);
        check_misuse(uapi16_manifest_writer_add_signature(w, NULL, &e), &e, EINVAL);
        /* None of that changed the writer. */
        check_eq(uapi16_manifest_writer_add_tree(w, tree, UAPI16_ADD_NONE, &e), 0);
        check(!e);
}

/* Checks that the file `fd` holds `text` and nothing else. */
static void check_holds(int fd, const char *text) {
        _cleanup_(freep) char *data = NULL;
        size_t size;

        data = read_all(fd, &size);
        check_same(data, size, text, strlen(text));
}

/*
 * A writer that handed its signed part to a signer finishes only with a
 * signature object: a sorting writer once it wrote its signed part, with a
 * callback or without one, a writer of records with a callback and one
 * behind a signed part. Their finish fails with UAPI16_ERROR_UNSIGNED and
 * writes nothing more, and is the end of the writer. The finish without a
 * signature object writes what the finish of a writer for nobody writes,
 * and after one fails with -EINVAL and changes nothing. A refused one
 * doesn't count, and a writer that a write ended says so first.
 */
static void test_unsigned_finishes(void) {
        _cleanup_(closep) int out = make_dir(tmp_fd, "unsigned"), fd = scratch_file(), plain = scratch_file(),
                              full = open("/dev/full", O_WRONLY | O_CLOEXEC);
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *sorting = NULL;
        _cleanup_(uapi16_manifest_report_freep) uapi16_manifest_report *report = NULL, *unsigned_report = NULL;
        _cleanup_(uapi16_writer_freep) uapi16_writer *w = NULL;
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *pkcs7 = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *a = make_object("a"), *read = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *e = NULL;
        _cleanup_(freep) char *expected = NULL;
        struct pieces taken = { .size = 0 };
        size_t expected_size;
        int r;

        check(full >= 0);
        check_eq(uapi16_signature_object_new("pkcs7", &pkcs7), 0);

        /* A sorting writer that wrote its signed part, with a callback and
         * without one. Its new file goes, and a finish that comes again
         * returns the same, also the one without a signature object. */
        for (int with_callback = 0; with_callback < 2; with_callback++) {
                check_eq(uapi16_manifest_writer_create_at(o, out, "m", &sorting, NULL), 0);
                check_eq(uapi16_manifest_writer_add_object(sorting, a, NULL), 0);
                if (with_callback)
                        check_eq(uapi16_manifest_writer_set_signed_part_fn(sorting, keep_piece, &taken), 0);
                r = uapi16_manifest_writer_finish_signed_part(sorting, NULL, NULL);
                check_eq(r, 0);
                r = uapi16_manifest_writer_finish(sorting, &report, &e);
                check_error(r, e, UAPI16_ERROR_UNSIGNED, ENOKEY, NULL, 0);
                check_str(uapi16_error_message(e),
                          "the signed part went to a signer, and the writer added no signature object");
                e = uapi16_error_free(e);
                check(!report);
                check_eq(uapi16_manifest_writer_finish(sorting, NULL, NULL), -ENOKEY);
                check_eq(uapi16_manifest_writer_finish_unsigned(sorting, NULL, NULL), -ENOKEY);
                check_ended(uapi16_manifest_writer_add_signature(sorting, pkcs7, &e), &e);
                sorting = uapi16_manifest_writer_free(sorting);
                check_eq(count_entries(tmp_fd, "unsigned"), 0);
        }
        /* One of a descriptor leaves its signed part there, without a
         * trailer, which no reader takes. */
        check_eq(uapi16_manifest_writer_open(o, fd, &sorting, NULL), 0);
        check_eq(uapi16_manifest_writer_add_object(sorting, a, NULL), 0);
        check_eq(uapi16_manifest_writer_finish_signed_part(sorting, NULL, NULL), 0);
        check_eq(uapi16_manifest_writer_finish(sorting, NULL, NULL), -ENOKEY);
        sorting = uapi16_manifest_writer_free(sorting);
        reader = open_reader(fd);
        check_eq(uapi16_reader_next(reader, &read, NULL), UAPI16_READ_FILE);
        check_refused(uapi16_reader_next(reader, &read, &e), &e, "noTrailer", NULL, NULL);
        reader = uapi16_reader_free(reader);

        /* Without a signature object it writes what a writer writes that
         * wrote no signed part, before its signed part and after it. */
        check_eq(uapi16_manifest_writer_open(o, plain, &sorting, NULL), 0);
        check_eq(uapi16_manifest_writer_add_object(sorting, a, NULL), 0);
        check_eq(uapi16_manifest_writer_finish(sorting, &report, NULL), 0);
        sorting = uapi16_manifest_writer_free(sorting);
        expected = read_all(plain, &expected_size);
        for (int signed_part = 0; signed_part < 2; signed_part++) {
                empty(fd);
                check_eq(uapi16_manifest_writer_open(o, fd, &sorting, NULL), 0);
                check_eq(uapi16_manifest_writer_add_object(sorting, a, NULL), 0);
                if (signed_part)
                        check_eq(uapi16_manifest_writer_finish_signed_part(sorting, NULL, NULL), 0);
                check_eq(uapi16_manifest_writer_finish_unsigned(sorting, &unsigned_report, NULL), 0);
                check_same_report(unsigned_report, report);
                unsigned_report = uapi16_manifest_report_free(unsigned_report);
                check_eq(uapi16_manifest_writer_finish_unsigned(sorting, &unsigned_report, NULL), 0);
                check_same_report(unsigned_report, report);
                unsigned_report = uapi16_manifest_report_free(unsigned_report);
                sorting = uapi16_manifest_writer_free(sorting);
                check_holds(fd, expected);
        }
        /* After a signature object it changes nothing, and the finish
         * writes the signature object. */
        empty(fd);
        check_eq(uapi16_manifest_writer_open(o, fd, &sorting, NULL), 0);
        check_eq(uapi16_manifest_writer_add_object(sorting, a, NULL), 0);
        check_eq(uapi16_manifest_writer_finish_signed_part(sorting, NULL, NULL), 0);
        check_eq(uapi16_manifest_writer_add_signature(sorting, pkcs7, NULL), 0);
        check_misuse(uapi16_manifest_writer_finish_unsigned(sorting, NULL, &e), &e, EINVAL);
        check_eq(uapi16_manifest_writer_finish(sorting, NULL, NULL), 0);
        sorting = uapi16_manifest_writer_free(sorting);
        check_holds(fd, ROOT FILE_OBJECT("a") SIGNATURE_OBJECT("pkcs7") TRAILER);
        /* A refused one doesn't count. */
        check_eq(uapi16_manifest_writer_open(o, null_fd, &sorting, NULL), 0);
        check_eq(uapi16_manifest_writer_set_max_signatures(sorting, 0), 0);
        check_eq(uapi16_manifest_writer_finish_signed_part(sorting, NULL, NULL), 0);
        check_eq(uapi16_manifest_writer_add_signature(sorting, pkcs7, NULL), -E2BIG);
        check_eq(uapi16_manifest_writer_finish(sorting, NULL, NULL), -ENOKEY);
        sorting = uapi16_manifest_writer_free(sorting);
        check_misuse(uapi16_manifest_writer_finish_unsigned(NULL, NULL, &e), &e, EINVAL);

        /* A writer of records with a callback writes no trailer without a
         * signature object, and once it wrote one changes nothing. */
        empty(fd);
        check_eq(new_and_begin(fd, NULL, keep_piece, &taken, &w, NULL), 0);
        r = uapi16_writer_finish(w, &e);
        check_error(r, e, UAPI16_ERROR_UNSIGNED, ENOKEY, NULL, 0);
        check_str(uapi16_error_message(e), "the signed part went to a signer, and the writer wrote no signature object");
        e = uapi16_error_free(e);
        check_eq(uapi16_writer_finish(w, NULL), -ENOKEY);
        check_eq(uapi16_writer_finish_unsigned(w, NULL), -ENOKEY);
        w = uapi16_writer_free(w);
        check_holds(fd, ROOT);
        empty(fd);
        check_eq(new_and_begin(fd, NULL, keep_piece, &taken, &w, NULL), 0);
        check_eq(uapi16_writer_finish_unsigned(w, NULL), 0);
        w = uapi16_writer_free(w);
        check_holds(fd, ROOT TRAILER);
        empty(fd);
        check_eq(new_and_begin(fd, NULL, keep_piece, &taken, &w, NULL), 0);
        check_eq(uapi16_writer_write_signature(w, pkcs7, NULL), 0);
        check_misuse(uapi16_writer_finish_unsigned(w, &e), &e, EINVAL);
        check_eq(uapi16_writer_finish(w, NULL), 0);
        w = uapi16_writer_free(w);
        check_holds(fd, ROOT SIGNATURE_OBJECT("pkcs7") TRAILER);
        /* Without a callback it finishes as ever. */
        empty(fd);
        check_eq(new_and_begin(fd, NULL, NULL, NULL, &w, NULL), 0);
        check_eq(uapi16_writer_finish(w, NULL), 0);
        w = uapi16_writer_free(w);
        check_holds(fd, ROOT TRAILER);
        /* Behind a signed part it needs a signature object as well. */
        empty(fd);
        check_eq(new_behind(fd, &w, NULL), 0);
        check_eq(uapi16_writer_finish(w, NULL), -ENOKEY);
        w = uapi16_writer_free(w);
        check_holds(fd, "");
        check_eq(new_behind(fd, &w, NULL), 0);
        check_eq(uapi16_writer_finish_unsigned(w, NULL), 0);
        w = uapi16_writer_free(w);
        check_holds(fd, TRAILER);
        /* A refused one doesn't count. */
        check_eq(new_behind(null_fd, &w, NULL), 0);
        check_eq(uapi16_writer_set_max_signatures(w, 0), 0);
        check_eq(uapi16_writer_write_signature(w, pkcs7, NULL), -E2BIG);
        check_eq(uapi16_writer_finish(w, NULL), -ENOKEY);
        w = uapi16_writer_free(w);
        /* A writer that a write ended says so first. */
        check_eq(new_behind(full, &w, NULL), 0);
        check_eq(uapi16_writer_write_signature(w, pkcs7, NULL), -ENOSPC);
        r = uapi16_writer_finish(w, &e);
        check_error(r, e, UAPI16_ERROR_ENDED, ESTALE, NULL, 0);
        e = uapi16_error_free(e);
        r = uapi16_writer_finish_unsigned(w, &e);
        check_error(r, e, UAPI16_ERROR_ENDED, ESTALE, NULL, 0);
        e = uapi16_error_free(e);
        w = uapi16_writer_free(w);
        check_misuse(uapi16_writer_finish_unsigned(NULL, &e), &e, EINVAL);
}

/*
 * What the tests take of libcrypto of OpenSSL 3, which they load where it is
 * installed and pass over where it is not: neither uapi16 nor the build of
 * the tests depends on it. The types of OpenSSL are void here.
 */
struct crypto {
        void *(*keygen)(void *libctx, const char *propq, const char *type, ...);
        void (*key_free)(void *key);
        void *(*context_new)(void);
        void (*context_free)(void *context);
        const void *(*sha256)(void);
        int (*sign_init)(void *context, void **key_context, const void *md, void *engine, void *key);
        int (*sign_update)(void *context, const void *data, size_t size);
        int (*sign_final)(void *context, unsigned char *signature, size_t *size);
        int (*sign)(void *context, unsigned char *signature, size_t *size, const unsigned char *data,
                    size_t data_size);
        int (*verify_init)(void *context, void **key_context, const void *md, void *engine, void *key);
        int (*verify_update)(void *context, const void *data, size_t size);
        int (*verify_final)(void *context, const unsigned char *signature, size_t size);
        int (*verify)(void *context, const unsigned char *signature, size_t size, const unsigned char *data,
                      size_t data_size);
};

/* Loads libcrypto of OpenSSL 3 into `c`, unless it is not there or lacks a
 * function. It stays loaded until the process exits, as OpenSSL wants. */
static bool load_crypto(struct crypto *c) {
        static const struct {
                size_t offset;
                const char *name;
        } functions[] = {
                { offsetof(struct crypto, keygen), "EVP_PKEY_Q_keygen" },
                { offsetof(struct crypto, key_free), "EVP_PKEY_free" },
                { offsetof(struct crypto, context_new), "EVP_MD_CTX_new" },
                { offsetof(struct crypto, context_free), "EVP_MD_CTX_free" },
                { offsetof(struct crypto, sha256), "EVP_sha256" },
                { offsetof(struct crypto, sign_init), "EVP_DigestSignInit" },
                { offsetof(struct crypto, sign_update), "EVP_DigestSignUpdate" },
                { offsetof(struct crypto, sign_final), "EVP_DigestSignFinal" },
                { offsetof(struct crypto, sign), "EVP_DigestSign" },
                { offsetof(struct crypto, verify_init), "EVP_DigestVerifyInit" },
                { offsetof(struct crypto, verify_update), "EVP_DigestVerifyUpdate" },
                { offsetof(struct crypto, verify_final), "EVP_DigestVerifyFinal" },
                { offsetof(struct crypto, verify), "EVP_DigestVerify" },
        };
        void *library = dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL);

        if (!library)
                return false;
        for (size_t i = 0; i < ELEMENTSOF(functions); i++) {
                void *function = dlsym(library, functions[i].name);

                if (!function)
                        return false;
                /* dlsym() returns a function as a pointer to an object,
                 * which POSIX has the same as a pointer to a function. */
                memcpy((char *) c + functions[i].offset, &function, sizeof(function));
        }
        return true;
}

/* A key of a test, the mechanism its signature objects have, and the digest
 * its signature takes the signed part into, a piece at a time: none for
 * Ed25519, which takes the signed part whole. */
struct test_key {
        const char *mechanism;
        void *key;
        const void *md;
};

/* What signs or verifies the signed part of a manifest with up to two keys,
 * as a callback hands it over: a context of OpenSSL for each key, all of
 * the signed part, for a key that takes it whole, and a descriptor it is
 * copied to as well, unless that is -1. */
struct ossl {
        const struct crypto *c;
        const struct test_key *keys[2];
        void *contexts[2];
        size_t n;
        bool verify;
        char *whole;
        size_t size;
        int copy_to;
};

static void ossl_start(struct ossl *s, const struct crypto *c, bool verify, size_t n,
                       const struct test_key *const keys[]) {
        check(n <= ELEMENTSOF(s->keys));
        *s = (struct ossl) { .c = c, .n = n, .verify = verify, .copy_to = -1 };
        for (size_t i = 0; i < n; i++) {
                int (*init)(void *, void **, const void *, void *, void *) = verify ? c->verify_init : c->sign_init;

                s->keys[i] = keys[i];
                s->contexts[i] = c->context_new();
                check(s->contexts[i]);
                check_eq(init(s->contexts[i], NULL, keys[i]->md, NULL, keys[i]->key), 1);
        }
}

static void ossl_end(struct ossl *s) {
        for (size_t i = 0; i < s->n; i++)
                s->c->context_free(s->contexts[i]);
        free(s->whole);
}

/* A callback that takes a piece of the signed part into the struct ossl at
 * `userdata`: into the digest of each key that has one, and into the whole
 * signed part, and that copies it where the struct says. */
static int ossl_piece(const void *data, size_t size, void *userdata) {
        struct ossl *s = userdata;
        char *whole = realloc(s->whole, s->size + size);

        if (!whole)
                return -ENOMEM;
        memcpy(whole + s->size, data, size);
        s->whole = whole;
        s->size += size;
        if (s->copy_to >= 0 && write(s->copy_to, data, size) != (ssize_t) size)
                return -EIO;
        for (size_t i = 0; i < s->n; i++) {
                int (*update)(void *, const void *, size_t) = s->verify ? s->c->verify_update : s->c->sign_update;

                if (s->keys[i]->md && update(s->contexts[i], data, size) != 1)
                        return -EIO;
        }
        return 0;
}

/* The signature object of key `i` of `s` over what its callback took. */
static uapi16_signature_object *ossl_sign(struct ossl *s, size_t i) {
        uapi16_signature_object *signature = NULL;
        unsigned char data[1024];
        size_t size = sizeof(data);

        if (s->keys[i]->md)
                check_eq(s->c->sign_final(s->contexts[i], data, &size), 1);
        else
                check_eq(s->c->sign(s->contexts[i], data, &size, (const unsigned char *) s->whole, s->size), 1);
        check_eq(uapi16_signature_object_new(s->keys[i]->mechanism, &signature), 0);
        check_eq(uapi16_signature_object_set_data(signature, data, size), 0);
        return signature;
}

/* Whether `signature` is one of key `i` of `s` over what its callback took.
 * A context of OpenSSL verifies one signature. */
static bool ossl_verify(struct ossl *s, size_t i, const uapi16_signature_object *signature) {
        const void *data;
        size_t size;

        if (uapi16_signature_object_data(signature, &data, &size) < 0)
                return false;
        if (s->keys[i]->md)
                return s->c->verify_final(s->contexts[i], data, size) == 1;
        return s->c->verify(s->contexts[i], data, size, (const unsigned char *) s->whole, s->size) == 1;
}

/*
 * Reads the manifest of `size` bytes at `text`, from memory where `piece` is
 * 0 and fed `piece` bytes at a time where it is not, and verifies its
 * signature objects with the `n` keys `keys`, which have one each at most,
 * by their mechanisms. Returns how many are good, once the reader read the
 * trailer, or what the reader failed with.
 */
static int read_verified(const struct crypto *c, size_t n, const struct test_key *const keys[], const char *text,
                         size_t size, size_t piece) {
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *o = NULL;
        _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *signature = NULL;
        bool in_signatures = false, ended = false;
        size_t at = 0, taken;
        struct ossl v;
        int r, good = 0;

        ossl_start(&v, c, true, n, keys);
        if (piece == 0)
                check_eq(uapi16_reader_open_memory(text, size, &reader, NULL), 0);
        else
                check_eq(uapi16_reader_new(&reader), 0);
        check_eq(uapi16_reader_set_signed_part_fn(reader, ossl_piece, &v), 0);
        for (;;) {
                r = in_signatures ? uapi16_reader_next_signature(reader, &signature, NULL)
                                  : uapi16_reader_next(reader, &o, NULL);
                if (r == -EAGAIN) {
                        /* Only a fed reader waits, until its input ended. */
                        check(piece > 0 && !ended);
                        if (at == size) {
                                check_eq(uapi16_reader_feed_end(reader), 0);
                                ended = true;
                        } else {
                                r = uapi16_reader_feed(reader, text + at, size - at < piece ? size - at : piece,
                                                       &taken, NULL);
                                check_eq(r, 0);
                                at += taken;
                        }
                        continue;
                }
                if (r < 0 || r == UAPI16_READ_END)
                        break;
                if (r == UAPI16_READ_SIGNATURES_BEGIN)
                        in_signatures = true;
                else if (r == UAPI16_READ_SIGNATURE)
                        for (size_t i = 0; i < n; i++)
                                if (!strcmp(mechanism_of(signature), keys[i]->mechanism) &&
                                    ossl_verify(&v, i, signature))
                                        good++;
        }
        reader = uapi16_reader_free(reader);
        ossl_end(&v);
        return r < 0 ? r : good;
}

/* A manifest of two files, which a writer of records writes to `fd`, and
 * which `key` signs as it is written. */
static void write_signed_records(const struct crypto *c, const struct test_key *key, int fd) {
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *a = make_hello("a"), *b = make_hello("b");
        _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *signature = NULL;
        uapi16_writer *w = NULL;
        struct ossl s;

        ossl_start(&s, c, false, 1, &key);
        check_eq(new_and_begin(fd, NULL, ossl_piece, &s, &w, NULL), 0);
        check_eq(uapi16_writer_write_file(w, a, NULL), 0);
        check_eq(uapi16_writer_write_file(w, b, NULL), 0);
        /* The callback had all of the signed part by now. */
        signature = ossl_sign(&s, 0);
        check_eq(uapi16_writer_write_signature(w, signature, NULL), 0);
        check_eq(uapi16_writer_finish(w, NULL), 0);
        w = uapi16_writer_free(w);
        ossl_end(&s);
}

/* A manifest of the tree `tree` and of the file "zzz", which a sorting
 * writer writes to `fd`, and which `key` signs at the end of the signed
 * part. */
static void write_signed_tree(const struct crypto *c, const struct test_key *key, int tree, int fd) {
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *zzz = make_hello("zzz");
        _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *signature = NULL;
        uapi16_manifest_writer *w = NULL;
        struct ossl s;

        ossl_start(&s, c, false, 1, &key);
        check_eq(uapi16_manifest_writer_open(o, fd, &w, NULL), 0);
        check_eq(uapi16_manifest_writer_add_tree(w, tree, UAPI16_ADD_NONE, NULL), 0);
        check_eq(uapi16_manifest_writer_add_object(w, zzz, NULL), 0);
        check_eq(uapi16_manifest_writer_set_signed_part_fn(w, ossl_piece, &s), 0);
        check_eq(uapi16_manifest_writer_finish_signed_part(w, NULL, NULL), 0);
        signature = ossl_sign(&s, 0);
        check_eq(uapi16_manifest_writer_add_signature(w, signature, NULL), 0);
        check_eq(uapi16_manifest_writer_finish(w, NULL, NULL), 0);
        w = uapi16_manifest_writer_free(w);
        ossl_end(&s);
}

/* Copies the manifest of `size` bytes at `text` to `fd` as a second signer
 * does, which adds a signature of `key`: the signed part as the callback of
 * its reader gets it, and once the reader read the trailer, the signature
 * objects the reader read and its own. Returns what the reader failed
 * with. */
static int sign_again_with(const struct crypto *c, const struct test_key *key, const char *text, size_t size, int fd) {
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *o = NULL;
        _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *signature = NULL, *mine = NULL;
        uapi16_writer *w = NULL;
        struct ossl s;
        int r;

        ossl_start(&s, c, false, 1, &key);
        s.copy_to = fd;
        check_eq(uapi16_reader_open_memory(text, size, &reader, NULL), 0);
        check_eq(uapi16_reader_set_signed_part_fn(reader, ossl_piece, &s), 0);
        while ((r = uapi16_reader_next(reader, &o, NULL)) == UAPI16_READ_ROOT || r == UAPI16_READ_FILE)
                ;
        if (r >= 0)
                check_eq(new_behind(fd, &w, NULL), 0);
        if (r == UAPI16_READ_SIGNATURES_BEGIN)
                while ((r = uapi16_reader_next_signature(reader, &signature, NULL)) == UAPI16_READ_SIGNATURE)
                        check_eq(uapi16_writer_write_signature(w, signature, NULL), 0);
        if (r == UAPI16_READ_END) {
                mine = ossl_sign(&s, 0);
                check_eq(uapi16_writer_write_signature(w, mine, NULL), 0);
                check_eq(uapi16_writer_finish(w, NULL), 0);
        }
        w = uapi16_writer_free(w);
        reader = uapi16_reader_free(reader);
        ossl_end(&s);
        return r < 0 ? r : 0;
}

/*
 * Signatures of OpenSSL over what the callbacks hand over, where libcrypto
 * of OpenSSL 3 is installed: ECDSA with P-256 and RSA, both with SHA-256,
 * whose digests take the signed part a piece at a time, as the callbacks
 * hand it over, and Ed25519, which takes it whole. A writer of records and
 * a sorting writer sign what they write, and a reader verifies it, from
 * memory and fed in pieces of every size. A manifest with one digit of a
 * hash changed is a manifest still, and its signature is bad. A second
 * signer adds a signature to a signed manifest, and both are good, but it
 * signs no manifest that is cut.
 */
static void test_openssl(void) {
        _cleanup_(closep) int tree = -1;
        struct test_key keys[3];
        struct crypto c;

        if (!load_crypto(&c)) {
                fprintf(stderr, "skipping signatures of OpenSSL: no libcrypto.so.3 of OpenSSL 3\n");
                return;
        }
        keys[0] = (struct test_key) { "x-test-ecdsa-p256-sha256", c.keygen(NULL, NULL, "EC", "P-256"), c.sha256() };
        keys[1] = (struct test_key) { "x-test-rsa-sha256", c.keygen(NULL, NULL, "RSA", (size_t) 2048), c.sha256() };
        keys[2] = (struct test_key) { "x-test-ed25519", c.keygen(NULL, NULL, "ED25519"), NULL };
        tree = make_tree("openssl");
        for (size_t i = 0; i < ELEMENTSOF(keys); i++) {
                const struct test_key *key = &keys[i], *both[] = { key, &keys[(i + 1) % ELEMENTSOF(keys)] };
                _cleanup_(closep) int records = scratch_file(), sorted = scratch_file(), copy = scratch_file();
                _cleanup_(freep) char *text = NULL, *tree_text = NULL, *copied = NULL;
                size_t size, tree_size, copied_size;
                char *digit;

                check(key->key);
                write_signed_records(&c, key, records);
                text = read_all(records, &size);
                for (size_t piece = 0; piece <= size; piece++)
                        check_eq(read_verified(&c, 1, &key, text, size, piece), 1);
                digit = strstr(text, SHA256_OF_HELLO);
                check(digit);
                *digit = *digit == '0' ? '1' : '0';
                check_eq(read_verified(&c, 1, &key, text, size, 0), 0);
                *digit = SHA256_OF_HELLO[0];

                write_signed_tree(&c, key, tree, sorted);
                tree_text = read_all(sorted, &tree_size);
                check_eq(read_verified(&c, 1, &key, tree_text, tree_size, 0), 1);
                check_eq(read_verified(&c, 1, &key, tree_text, tree_size, 7), 1);

                check_eq(sign_again_with(&c, both[1], tree_text, tree_size, copy), 0);
                copied = read_all(copy, &copied_size);
                check_eq(read_verified(&c, 2, both, copied, copied_size, 0), 2);
                check_eq(read_verified(&c, 2, both, copied, copied_size, 3), 2);
                /* Cut inside the trailer, the manifest fails before the
                 * second signer signs. */
                empty(copy);
                check_eq(sign_again_with(&c, both[1], tree_text, tree_size - 5, copy), -EBADMSG);
        }
        for (size_t i = 0; i < ELEMENTSOF(keys); i++)
                c.key_free(keys[i].key);
}

/* The SHA-256 hash of data that comes in pieces. */
static void test_sha256(void) {
        _cleanup_(uapi16_sha256_context_freep) uapi16_sha256_context *s = make_sha256();
        _cleanup_(uapi16_sha256_context_freep) uapi16_sha256_context *abc = make_sha256();
        _cleanup_(uapi16_sha256_context_freep) uapi16_sha256_context *blocks = make_sha256();
        _cleanup_(uapi16_sha256_context_freep) uapi16_sha256_context *million = make_sha256();
        static const char two_blocks[] = TWO_BLOCKS;
        uapi16_sha256_digest_t hash, again;
        char thousand[1000];

        check(s && abc && blocks && million);

        /* The hash of no data, which takes no pointer. */
        check_eq(uapi16_sha256_context_update(s, NULL, 0), 0);
        check_eq(uapi16_sha256_context_update(s, unreadable(), 0), 0);
        check_eq(uapi16_sha256_context_finish(s, &hash), 0);
        check_hash(&hash, SHA256_OF_NOTHING);

        /* A computation that is finished takes nothing more, and gives its
         * hash again. */
        memset(&again, 0, sizeof(again));
        check_eq(uapi16_sha256_context_finish(s, &again), 0);
        check_hash(&again, SHA256_OF_NOTHING);
        check_eq(uapi16_sha256_context_update(s, "abc", 3), -ESTALE);
        check_eq(uapi16_sha256_context_update(s, NULL, 0), -ESTALE);
        check_eq(uapi16_sha256_context_finish(s, &again), 0);
        check_hash(&again, SHA256_OF_NOTHING);
        /* A call that is not valid fails for that still. */
        check_eq(uapi16_sha256_context_update(s, NULL, 3), -EINVAL);
        check_eq(uapi16_sha256_context_finish(s, NULL), -EINVAL);

        /* "abc" in one piece, and with data that is missing in between,
         * or of a size that no data has, which is refused and not taken. */
        check_eq(uapi16_sha256_context_update(abc, "ab", 2), 0);
        check_eq(uapi16_sha256_context_update(abc, NULL, 1), -EINVAL);
        check_eq(uapi16_sha256_context_update(abc, "c", (size_t) SSIZE_MAX + 1), -EINVAL);
        check_eq(uapi16_sha256_context_update(abc, "c", SIZE_MAX), -EINVAL);
        check_eq(uapi16_sha256_context_finish(abc, NULL), -EINVAL);
        check_eq(uapi16_sha256_context_update(abc, "c", 1), 0);
        check_eq(uapi16_sha256_context_finish(abc, &hash), 0);
        check_hash(&hash, SHA256_OF_ABC);

        /* Two blocks of data in pieces of every size from one byte on. */
        for (size_t done = 0, piece = 1; done < strlen(two_blocks); done += piece, piece++) {
                if (piece > strlen(two_blocks) - done)
                        piece = strlen(two_blocks) - done;
                check_eq(uapi16_sha256_context_update(blocks, two_blocks + done, piece), 0);
        }
        check_eq(uapi16_sha256_context_finish(blocks, &hash), 0);
        check_hash(&hash, SHA256_OF_TWO_BLOCKS);

        /* A million bytes, a thousand at a time. */
        memset(thousand, 'a', sizeof(thousand));
        for (int i = 0; i < 1000; i++)
                check_eq(uapi16_sha256_context_update(million, thousand, sizeof(thousand)), 0);
        check_eq(uapi16_sha256_context_finish(million, &hash), 0);
        check_hash(&hash, SHA256_OF_A_MILLION_A);

        /* No computation is none to give data to. */
        check_eq(uapi16_sha256_context_update(NULL, "abc", 3), -EINVAL);
        check_eq(uapi16_sha256_context_finish(NULL, &hash), -EINVAL);
        check_hash(&hash, SHA256_OF_A_MILLION_A);

        /* A computation needs a pointer to be stored in. Freeing returns
         * NULL, and takes NULL. */
        check_eq(uapi16_sha256_context_new(NULL), -EINVAL);
        s = uapi16_sha256_context_free(s);
        check(!s);
        check(!uapi16_sha256_context_free(NULL));
}

/* What qsort() compares two names with. */
static int compare_names(const void *a, const void *b) {
        return uapi16_name_compare(*(const char *const *) a, *(const char *const *) b);
}


/*
 * The order of names, which is that of a manifest, and the names of the
 * features, which are those of the specification.
 */
static void test_names_and_features(void) {
        /* The names of the files of a tree in the order of a manifest: a
         * directory right before what is in it, which is not the order of
         * their bytes. */
        static const char *const sorted[] = {
                "a",  "a/x", "a/x/y", "a/y", "a-b", "a-b/c", "a.b", "a0",
                "b", "\xc3\xa9", "\xef\xbd\xa1", "\xf0\x9f\x98\x80",
        };
        static const struct {
                uapi16_feature_t feature;
                const char *name;
        } features[] = {
                { UAPI16_FEATURE_MODE, "mode" },
                { UAPI16_FEATURE_UID, "uid" },
                { UAPI16_FEATURE_GID, "gid" },
                { UAPI16_FEATURE_USER_NAME, "user-name" },
                { UAPI16_FEATURE_GROUP_NAME, "group-name" },
                { UAPI16_FEATURE_SIZE, "size" },
                { UAPI16_FEATURE_SHA256, "sha256" },
                { UAPI16_FEATURE_SYMLINK, "symlink" },
                { UAPI16_FEATURE_DEVICE, "device" },
                { UAPI16_FEATURE_HARDLINK, "hardlink" },
                { UAPI16_FEATURE_MTIME, "mtime" },
                { UAPI16_FEATURE_USER_XATTR, "user-xattr" },
                { UAPI16_FEATURE_FLAG_HIDDEN, "flag-hidden" },
                { UAPI16_FEATURE_FLAG_SYSTEM, "flag-system" },
                { UAPI16_FEATURE_FLAG_ARCHIVE, "flag-archive" },
                { UAPI16_FEATURE_FLAG_APPEND_ONLY, "flag-append-only" },
                { UAPI16_FEATURE_FLAG_IMMUTABLE, "flag-immutable" },
                { UAPI16_FEATURE_FLAG_NO_ATIME, "flag-no-atime" },
                { UAPI16_FEATURE_FLAG_NO_COW, "flag-no-cow" },
                { UAPI16_FEATURE_FLAG_NO_DUMP, "flag-no-dump" },
                { UAPI16_FEATURE_READ_ONLY, "read-only" },
                { UAPI16_FEATURE_FS_UUID, "fs-uuid" },
                { UAPI16_FEATURE_FS_LABEL, "fs-label" },
                { UAPI16_FEATURE_FAT_SERIAL, "fat-serial" },
                { UAPI16_FEATURE_GPT_LABEL, "gpt-label" },
                { UAPI16_FEATURE_GPT_UUID, "gpt-uuid" },
                { UAPI16_FEATURE_GPT_TYPE_UUID, "gpt-type-uuid" },
                { UAPI16_FEATURE_GPT_DISK_UUID, "gpt-disk-uuid" },
                { UAPI16_FEATURE_GPT_FLAGS, "gpt-flags" },
                { UAPI16_FEATURE_GPT_FLAG_NO_AUTO, "gpt-flag-no-auto" },
                { UAPI16_FEATURE_GPT_FLAG_GROW_FILE_SYSTEM, "gpt-flag-grow-file-system" },
        };
        static const uapi16_feature_t no_features[] = {
                UAPI16_FEATURE_NONE, NO_FEATURE, UINT32_C(1) << 31, UINT32_MAX,
        };
        static const char *const no_feature_names[] = { "", "none", "MODE", "mode ", "user_xattr", "\xff" };
        _cleanup_(closep) int written = scratch_file();
        _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *o = make_options();
        _cleanup_(uapi16_manifest_writer_freep) uapi16_manifest_writer *w = NULL;
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        const char *names[ELEMENTSOF(sorted)];

        /* Two names compare as one of three numbers, those of the
         * comparison function of qsort(). */
        check_eq(uapi16_name_compare("a/x", "a-b"), UAPI16_NAME_BEFORE);
        check_eq(uapi16_name_compare("a-b", "a/x"), UAPI16_NAME_AFTER);
        check_eq(uapi16_name_compare("a/x", "a/x"), UAPI16_NAME_SAME);
        check(strcmp("a/x", "a-b") > 0);
        for (size_t i = 0; i < ELEMENTSOF(sorted); i++)
                for (size_t j = 0; j < ELEMENTSOF(sorted); j++) {
                        int order = uapi16_name_compare(sorted[i], sorted[j]);

                        if (i < j)
                                check_eq(order, UAPI16_NAME_BEFORE);
                        else if (i > j)
                                check_eq(order, UAPI16_NAME_AFTER);
                        else
                                check_eq(order, UAPI16_NAME_SAME);
                }

        /* No name is the empty name, which is that of the root and comes
         * first. */
        check_eq(uapi16_name_compare(NULL, NULL), UAPI16_NAME_SAME);
        check_eq(uapi16_name_compare(NULL, ""), UAPI16_NAME_SAME);
        check_eq(uapi16_name_compare("", NULL), UAPI16_NAME_SAME);
        check_eq(uapi16_name_compare(NULL, "a"), UAPI16_NAME_BEFORE);
        check_eq(uapi16_name_compare("a", NULL), UAPI16_NAME_AFTER);
        check_eq(uapi16_name_compare("", "a"), UAPI16_NAME_BEFORE);

        /* Strings that are not UTF-8 are no names. What is not UTF-8 in
         * them is replaced by U+FFFD, and they are compared after that, so
         * two different ones can be the same. */
        check_eq(uapi16_name_compare("\xff", "\xfe"), UAPI16_NAME_SAME);
        check_eq(uapi16_name_compare("a\xff" "b", "a\xfe" "b"), UAPI16_NAME_SAME);
        check_eq(uapi16_name_compare("\xff", "\xef\xbf\xbd"), UAPI16_NAME_SAME);
        check_eq(uapi16_name_compare("\xff", "a"), UAPI16_NAME_AFTER);
        check_eq(uapi16_name_compare("a", "\xff"), UAPI16_NAME_BEFORE);

        /* Names in any order are put into the order of a manifest with
         * qsort(). */
        for (size_t i = 0; i < ELEMENTSOF(sorted); i++)
                names[i] = sorted[(i * 7 + 3) % ELEMENTSOF(sorted)];
        qsort(names, ELEMENTSOF(names), sizeof(names[0]), compare_names);
        for (size_t i = 0; i < ELEMENTSOF(sorted); i++)
                check_str(names[i], sorted[i]);

        /* That is the order a writer lists file objects of these names
         * in, whatever order they came in, and the order a reader takes
         * them in. */
        check_eq(set_features(o, features_none()), 0);
        check_eq(uapi16_manifest_writer_open(o, written, &w, NULL), 0);
        for (size_t i = 0; i < ELEMENTSOF(sorted); i++) {
                const char *name = sorted[(i * 5 + 1) % ELEMENTSOF(sorted)];
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *file = make_object(name);
                bool directory = strcmp(name, "a") == 0 || strcmp(name, "a/x") == 0;

                /* What has files below it is a directory. */
                directory = directory || strcmp(name, "a-b") == 0;
                check_eq(uapi16_file_object_set_type(file, directory ? S_IFDIR : S_IFREG), 0);
                check_eq(uapi16_manifest_writer_add_object(w, file, NULL), 0);
        }
        check_eq(uapi16_manifest_writer_finish(w, NULL, NULL), 0);
        w = uapi16_manifest_writer_free(w);
        reader = open_reader(written);
        check_eq(order_of(root_of(reader)), UAPI16_ORDER_CODEPOINT);
        for (size_t i = 0; i < ELEMENTSOF(sorted); i++) {
                uapi16_file_object *file = next_object(reader, sorted[i]);

                check(!uapi16_file_object_free(file));
        }
        check_ends(reader);

        /* Every feature has the name the specification has for it, which
         * leads back to the feature. The name is a constant of the
         * library: the same string every time. The features are numbered
         * from 1 without a gap, so these are all of them. */
        check_eq(ELEMENTSOF(features), LAST_FEATURE_OF_PARTITIONS);
        for (size_t i = 0; i < ELEMENTSOF(features); i++) {
                const char *name = uapi16_feature_name(features[i].feature);

                check_eq(features[i].feature, i + 1);
                check_str(name, features[i].name);
                check(uapi16_feature_name(features[i].feature) == name);
                check_eq(uapi16_feature_from_name(name), features[i].feature);
                check_eq(uapi16_feature_from_name(features[i].name), features[i].feature);
        }

        /* A number that is no feature has no name, and a name that no
         * feature has is no feature. */
        for (size_t i = 0; i < ELEMENTSOF(no_features); i++)
                check(!uapi16_feature_name(no_features[i]));
        for (size_t i = 0; i < ELEMENTSOF(no_feature_names); i++)
                check_eq(uapi16_feature_from_name(no_feature_names[i]), UAPI16_FEATURE_NONE);
        check_eq(uapi16_feature_from_name(NULL), UAPI16_FEATURE_NONE);

        /* A walk from UAPI16_FEATURE_NONE gives every feature this library
         * has, once, in the order of their numbers, and ends with
         * UAPI16_FEATURE_NONE. A number that is no feature has none after
         * it. */
        {
                uapi16_feature_t f = UAPI16_FEATURE_NONE;
                size_t n = 0;

                while ((f = uapi16_feature_next(f)) != UAPI16_FEATURE_NONE) {
                        check(n < ELEMENTSOF(features));
                        check_eq(f, features[n++].feature);
                }
                check_eq(n, ELEMENTSOF(features));
        }
        for (size_t i = 1; i < ELEMENTSOF(no_features); i++)
                check_eq(uapi16_feature_next(no_features[i]), UAPI16_FEATURE_NONE);
        check_eq(uapi16_feature_next(LAST_FEATURE_OF_PARTITIONS), UAPI16_FEATURE_NONE);

        /* The default features are those of new options and of a manifest
         * that lists none, and no number that is no feature is one. */
        {
                _cleanup_(uapi16_manifest_options_freep) uapi16_manifest_options *fresh = make_options();
                _cleanup_(uapi16_file_object_freep) uapi16_file_object *root = make_object("");
                features_t defaults = features_none();

                for (uapi16_feature_t f = uapi16_feature_next(UAPI16_FEATURE_NONE); f != UAPI16_FEATURE_NONE;
                     f = uapi16_feature_next(f)) {
                        if (uapi16_feature_is_default(f))
                                defaults = WITH(defaults, f);
                        check_eq(uapi16_feature_is_default(f), uapi16_file_object_has_feature(root, f));
                }
                check_same_features(defaults, FEATURES(DEFAULT_FEATURES));
                check_options(fresh, defaults);
                for (size_t i = 0; i < ELEMENTSOF(no_features); i++)
                        check(!uapi16_feature_is_default(no_features[i]));
        }
}

/*
 * The numbers of the enums never change, so every one of them is pinned
 * here: a change of any fails this test. uapi16_feature_t is a plain enum,
 * the other enums are 64 bits wide, and uapi16_name_order_t is the one
 * that is signed.
 */
static void test_numbers(void) {
        /* uapi16_feature_t: a number each from 1, in the order of the header. */
        check_eq(UAPI16_FEATURE_NONE, 0);
        check_eq(UAPI16_FEATURE_MODE, 1);
        check_eq(UAPI16_FEATURE_UID, 2);
        check_eq(UAPI16_FEATURE_GID, 3);
        check_eq(UAPI16_FEATURE_USER_NAME, 4);
        check_eq(UAPI16_FEATURE_GROUP_NAME, 5);
        check_eq(UAPI16_FEATURE_SIZE, 6);
        check_eq(UAPI16_FEATURE_SHA256, 7);
        check_eq(UAPI16_FEATURE_SYMLINK, 8);
        check_eq(UAPI16_FEATURE_DEVICE, 9);
        check_eq(UAPI16_FEATURE_HARDLINK, 10);
        check_eq(UAPI16_FEATURE_MTIME, 11);
        check_eq(UAPI16_FEATURE_USER_XATTR, 12);
        check_eq(UAPI16_FEATURE_FLAG_HIDDEN, 13);
        check_eq(UAPI16_FEATURE_FLAG_SYSTEM, 14);
        check_eq(UAPI16_FEATURE_FLAG_ARCHIVE, 15);
        check_eq(UAPI16_FEATURE_FLAG_APPEND_ONLY, 16);
        check_eq(UAPI16_FEATURE_FLAG_IMMUTABLE, 17);
        check_eq(UAPI16_FEATURE_FLAG_NO_ATIME, 18);
        check_eq(UAPI16_FEATURE_FLAG_NO_COW, 19);
        check_eq(UAPI16_FEATURE_FLAG_NO_DUMP, 20);
        check_eq(UAPI16_FEATURE_READ_ONLY, 21);
        check_eq(UAPI16_FEATURE_FS_UUID, 22);
        check_eq(UAPI16_FEATURE_FS_LABEL, 23);
        check_eq(UAPI16_FEATURE_FAT_SERIAL, 24);
        check_eq(UAPI16_FEATURE_GPT_LABEL, 25);
        check_eq(UAPI16_FEATURE_GPT_UUID, 26);
        check_eq(UAPI16_FEATURE_GPT_TYPE_UUID, 27);
        check_eq(UAPI16_FEATURE_GPT_DISK_UUID, 28);
        check_eq(UAPI16_FEATURE_GPT_FLAGS, 29);
        check_eq(UAPI16_FEATURE_GPT_FLAG_NO_AUTO, 30);
        check_eq(UAPI16_FEATURE_GPT_FLAG_GROW_FILE_SYSTEM, 31);

        /* uapi16_order_t. */
        check_eq(UAPI16_ORDER_NONE, 0);
        check_eq(UAPI16_ORDER_CODEPOINT, 1);

        /* uapi16_complete_t. */
        check_eq(UAPI16_COMPLETE_YES, 0);
        check_eq(UAPI16_COMPLETE_NO_DIR, 1);
        check_eq(UAPI16_COMPLETE_NO, 2);

        /* uapi16_add_flag_t. */
        check_eq(UAPI16_ADD_NONE, 0);
        check_eq(UAPI16_ADD_CROSS_MOUNTS, 1 << 0);
        check_eq(UAPI16_ADD_GRACEFUL, 1 << 1);
        check_eq(UAPI16_ADD_ONLY_AVAILABLE_FEATURES, 1 << 2);

        /* uapi16_error_kind_t: 1 to 21, without 15 to 18, which were kinds
         * of errors of the data of files and are no others. */
        check_eq(UAPI16_ERROR_IO, 1);
        check_eq(UAPI16_ERROR_EXISTS, 2);
        check_eq(UAPI16_ERROR_DUPLICATE, 3);
        check_eq(UAPI16_ERROR_CHANGED, 4);
        check_eq(UAPI16_ERROR_HARDLINK_MISMATCH, 5);
        check_eq(UAPI16_ERROR_UNWRITABLE_NAME, 6);
        check_eq(UAPI16_ERROR_NOT_DIRECTORY, 7);
        check_eq(UAPI16_ERROR_FEATURE_UNAVAILABLE, 8);
        check_eq(UAPI16_ERROR_INVALID_ARGUMENT, 9);
        check_eq(UAPI16_ERROR_LOOP, 10);
        check_eq(UAPI16_ERROR_MISSING_PARENT, 11);
        check_eq(UAPI16_ERROR_TOO_LARGE, 12);
        check_eq(UAPI16_ERROR_ENDED, 13);
        check_eq(UAPI16_ERROR_MANIFEST, 14);
        check_eq(UAPI16_ERROR_REVOKED, 19);
        check_eq(UAPI16_ERROR_NOT_YET_VALID, 20);
        check_eq(UAPI16_ERROR_EXPIRED, 21);

        /* uapi16_name_problem_t. */
        check_eq(UAPI16_NAME_PROBLEM_NOT_UTF8, 1);
        check_eq(UAPI16_NAME_PROBLEM_EMPTY, 2);
        check_eq(UAPI16_NAME_PROBLEM_TOO_LONG, 3);
        check_eq(UAPI16_NAME_PROBLEM_RESERVED, 4);
        check_eq(UAPI16_NAME_PROBLEM_CONTROL_CHARACTER, 5);
        check_eq(UAPI16_NAME_PROBLEM_NONCHARACTER, 6);
        check_eq(UAPI16_NAME_PROBLEM_EMPTY_COMPONENT, 7);
        check_eq(UAPI16_NAME_PROBLEM_DOT_COMPONENT, 8);

        /* uapi16_manifest_problem_t, and the names of the rules, which
         * never change. A number that is no rule has none. */
        check_eq(UAPI16_MANIFEST_PROBLEM_NOT_JSON, 1);
        check_eq(UAPI16_MANIFEST_PROBLEM_DUPLICATE_KEY, 2);
        check_eq(UAPI16_MANIFEST_PROBLEM_INVALID_STRING, 3);
        check_eq(UAPI16_MANIFEST_PROBLEM_NOT_OBJECT, 4);
        check_eq(UAPI16_MANIFEST_PROBLEM_NOT_UTF8, 5);
        check_eq(UAPI16_MANIFEST_PROBLEM_NUL_BYTE, 6);
        check_eq(UAPI16_MANIFEST_PROBLEM_NO_RECORD_SEPARATOR, 7);
        check_eq(UAPI16_MANIFEST_PROBLEM_RECORD_TOO_LARGE, 8);
        check_eq(UAPI16_MANIFEST_PROBLEM_NO_OBJECTS, 9);
        check_eq(UAPI16_MANIFEST_PROBLEM_NO_TRAILER, 10);
        check_eq(UAPI16_MANIFEST_PROBLEM_DATA_AFTER_TRAILER, 11);
        check_eq(UAPI16_MANIFEST_PROBLEM_FILE_AFTER_SIGNATURE, 12);
        check_eq(UAPI16_MANIFEST_PROBLEM_INVALID_MEDIA_TYPE, 13);
        check_eq(UAPI16_MANIFEST_PROBLEM_ROOT_HAS_NAME, 14);
        check_eq(UAPI16_MANIFEST_PROBLEM_ROOT_NOT_DIRECTORY, 15);
        check_eq(UAPI16_MANIFEST_PROBLEM_NO_NAME, 16);
        check_eq(UAPI16_MANIFEST_PROBLEM_INVALID_NAME, 17);
        check_eq(UAPI16_MANIFEST_PROBLEM_DUPLICATE_NAME, 18);
        check_eq(UAPI16_MANIFEST_PROBLEM_MISPLACED, 19);
        check_eq(UAPI16_MANIFEST_PROBLEM_OUT_OF_ORDER, 20);
        check_eq(UAPI16_MANIFEST_PROBLEM_UNLISTED_FEATURE, 21);
        check_eq(UAPI16_MANIFEST_PROBLEM_NO_TARGET, 22);
        check_eq(UAPI16_MANIFEST_PROBLEM_UNKNOWN_TYPE, 23);
        check_eq(UAPI16_MANIFEST_PROBLEM_WRONG_FIELD_TYPE, 24);
        check_eq(UAPI16_MANIFEST_PROBLEM_FIELD_OUT_OF_RANGE, 25);
        check_eq(UAPI16_MANIFEST_PROBLEM_FIELD_NOT_PERMITTED, 26);
        check_eq(UAPI16_MANIFEST_PROBLEM_CONTRADICTION, 27);
        check_eq(UAPI16_MANIFEST_PROBLEM_INVALID_CONTENTS, 28);
        check_eq(UAPI16_MANIFEST_PROBLEM_INVALID_SIGNATURE, 29);
        check_eq(UAPI16_MANIFEST_PROBLEM_INVALID_EXTENDED_ATTRIBUTES, 30);
        check_eq(UAPI16_MANIFEST_PROBLEM_FIELD_CASE, 31);
        check_eq(UAPI16_MANIFEST_PROBLEM_KEY_NOT_PRINTABLE, 32);
        check_eq(UAPI16_MANIFEST_PROBLEM_EMPTY_RECORD, 33);
        check_eq(UAPI16_MANIFEST_PROBLEM_DIRECTORY_NOT_PERMITTED, 34);
        check_str(uapi16_manifest_problem_name(UAPI16_MANIFEST_PROBLEM_NOT_JSON), "notJson");
        check_str(uapi16_manifest_problem_name(UAPI16_MANIFEST_PROBLEM_NO_RECORD_SEPARATOR), "recordSeparator");
        check_str(uapi16_manifest_problem_name(UAPI16_MANIFEST_PROBLEM_RECORD_TOO_LARGE), "recordTooLarge");
        check_str(uapi16_manifest_problem_name(UAPI16_MANIFEST_PROBLEM_ROOT_HAS_NAME), "firstHasName");
        check_str(uapi16_manifest_problem_name(UAPI16_MANIFEST_PROBLEM_INVALID_EXTENDED_ATTRIBUTES),
                  "extendedAttributes");
        check_str(uapi16_manifest_problem_name(UAPI16_MANIFEST_PROBLEM_FIELD_CASE), "fieldCase");
        check_str(uapi16_manifest_problem_name(UAPI16_MANIFEST_PROBLEM_KEY_NOT_PRINTABLE), "keyNotPrintable");
        check_str(uapi16_manifest_problem_name(UAPI16_MANIFEST_PROBLEM_EMPTY_RECORD), "emptyRecord");
        check_str(uapi16_manifest_problem_name(UAPI16_MANIFEST_PROBLEM_DIRECTORY_NOT_PERMITTED),
                  "directoryNotPermitted");
        check(!uapi16_manifest_problem_name((uapi16_manifest_problem_t) 0));
        check(!uapi16_manifest_problem_name((uapi16_manifest_problem_t) 35));
        check(!uapi16_manifest_problem_name((uapi16_manifest_problem_t) UINT64_MAX));

        /* uapi16_read_only_t. */
        check_eq(UAPI16_READ_ONLY_UNSTATED, 0);
        check_eq(UAPI16_READ_ONLY_NO, 1);
        check_eq(UAPI16_READ_ONLY_YES, 2);

        /* uapi16_name_order_t: what a comparison function of qsort()
         * returns. */
        check_eq(UAPI16_NAME_BEFORE, -1);
        check_eq(UAPI16_NAME_SAME, 0);
        check_eq(UAPI16_NAME_AFTER, 1);

        /* uapi16_read_t. */
        check_eq(UAPI16_READ_END, 0);
        check_eq(UAPI16_READ_FILE, 1);
        check_eq(UAPI16_READ_SIGNATURES_BEGIN, 2);
        check_eq(UAPI16_READ_SIGNATURE, 3);

        /* uapi16_source_kind_t. */
        check_eq(UAPI16_SOURCE_KIND_FILE, 0);
        check_eq(UAPI16_SOURCE_KIND_URL, 1);
        check_eq(UAPI16_SOURCE_KIND_LITERAL, 2);

        /* uapi16_source_flag_t. */
        check_eq(UAPI16_SOURCE_FLAG_IMPLIED, 1 << 0);
        check_eq(UAPI16_SOURCE_FLAG_RANGE, 1 << 1);
        check_eq(UAPI16_SOURCE_FLAG_CUT, 1 << 2);

        /* uapi16_source_has_t. */
        check_eq(UAPI16_SOURCE_HAS_FILE, 1 << 0);
        check_eq(UAPI16_SOURCE_HAS_URL, 1 << 1);
        check_eq(UAPI16_SOURCE_HAS_LITERAL, 1 << 2);
        check_eq(UAPI16_SOURCE_HAS_ENCODING, 1 << 3);
        check_eq(UAPI16_SOURCE_HAS_ENCODED_SIZE, 1 << 4);
        check_eq(UAPI16_SOURCE_HAS_ENCODED_SHA256, 1 << 5);
        check_eq(UAPI16_SOURCE_HAS_ORIGINAL_SIZE, 1 << 6);
        check_eq(UAPI16_SOURCE_HAS_ORIGINAL_SHA256, 1 << 7);
        check_eq(UAPI16_SOURCE_HAS_STORED_SIZE, 1 << 8);
        check_eq(UAPI16_SOURCE_HAS_STORED_SHA256, 1 << 9);
        check_eq(UAPI16_SOURCE_HAS_DECODED_SIZE, 1 << 10);
        check_eq(UAPI16_SOURCE_HAS_DECODED_SHA256, 1 << 11);
        check_eq(UAPI16_SOURCE_HAS_DATA_SIZE, 1 << 12);
        check_eq(UAPI16_SOURCE_HAS_DATA_SHA256, 1 << 13);

        /* uapi16_refused_t. */
        check_eq(UAPI16_REFUSED_NONE, 0);
        check_eq(UAPI16_REFUSED_URL_SCHEME, 1);
        check_eq(UAPI16_REFUSED_IDENTITY_ENCODING, 2);
        check_eq(UAPI16_REFUSED_NO_FILE, 3);
        check_eq(UAPI16_REFUSED_ENCODING, 4);
        check_eq(UAPI16_REFUSED_CLIENT_HEADER_FIELD, 5);
        check_eq(UAPI16_REFUSED_UNVERIFIABLE, 6);
        check_eq(UAPI16_REFUSED_PART, 7);
        check_eq(UAPI16_REFUSED_SHORT_LITERAL, 8);

        /* uapi16_validity_t. */
        check_eq(UAPI16_VALIDITY_GOOD, 0);
        check_eq(UAPI16_VALIDITY_REVOKED, 1);

        /* uapi16_accept_flag_t: the kinds of sources and what they waive
         * from bit 0, the content codings from bit 16. */
        check_eq(UAPI16_ACCEPT_FILE, 1 << 0);
        check_eq(UAPI16_ACCEPT_URL, 1 << 1);
        check_eq(UAPI16_ACCEPT_LITERAL, 1 << 2);
        check_eq(UAPI16_ACCEPT_UNVERIFIABLE, 1 << 3);
        check_eq(UAPI16_ACCEPT_RANGE, 1 << 4);
        check_eq(UAPI16_ACCEPT_CUT, 1 << 5);
        check_eq(UAPI16_ACCEPT_URL_OTHER, 1 << 6);
        check_eq(UAPI16_ACCEPT_ENCODING_OTHER, 1 << 7);
        check_eq(UAPI16_ACCEPT_GZIP, 1 << 16);
        check_eq(UAPI16_ACCEPT_DEFLATE, 1 << 17);
        check_eq(UAPI16_ACCEPT_BR, 1 << 18);
        check_eq(UAPI16_ACCEPT_ZSTD, 1 << 19);
        check_eq(UAPI16_ACCEPT_COMPRESS, 1 << 20);
        check_eq(UAPI16_ACCEPT_DCB, 1 << 21);
        check_eq(UAPI16_ACCEPT_DCZ, 1 << 22);

        /* The flags of a partition that fields of a file object stand for,
         * as the Discoverable Partitions Specification has them. */
        check(UAPI16_GPT_FLAG_NO_AUTO == UINT64_C(1) << 63);
        check(UAPI16_GPT_FLAG_READ_ONLY == UINT64_C(1) << 60);
        check(UAPI16_GPT_FLAG_GROW_FILE_SYSTEM == UINT64_C(1) << 59);
        check_eq(UAPI16_GPT_LABEL_MAX, 36);

        /* uapi16_feature_t is a plain enum, and the other enums are 64 bits
         * wide. */
        check_eq(sizeof(uapi16_feature_t), sizeof(int));
        check_eq(sizeof(uapi16_order_t), 8);
        check_eq(sizeof(uapi16_add_flag_t), 8);
        check_eq(sizeof(uapi16_error_kind_t), 8);
        check_eq(sizeof(uapi16_name_problem_t), 8);
        check_eq(sizeof(uapi16_read_only_t), 8);
        check_eq(sizeof(uapi16_name_order_t), 8);
        check_eq(sizeof(uapi16_read_t), 8);
        check_eq(sizeof(uapi16_source_kind_t), 8);
        check_eq(sizeof(uapi16_source_flag_t), 8);
        check_eq(sizeof(uapi16_source_has_t), 8);
        check_eq(sizeof(uapi16_refused_t), 8);
        check_eq(sizeof(uapi16_accept_flag_t), 8);
        check_eq(sizeof(uapi16_gpt_flag_t), 8);
        check_eq(sizeof(uapi16_validity_t), 8);

        /* One of them is signed, and the others are not. */
        check((uapi16_name_order_t) -1 < 0);
        check((uapi16_order_t) -1 > 0 && (uapi16_add_flag_t) -1 > 0);
        check((uapi16_error_kind_t) -1 > 0 && (uapi16_name_problem_t) -1 > 0);
        check((uapi16_read_only_t) -1 > 0 && (uapi16_read_t) -1 > 0);
        check((uapi16_source_kind_t) -1 > 0 && (uapi16_source_flag_t) -1 > 0);
        check((uapi16_source_has_t) -1 > 0 && (uapi16_refused_t) -1 > 0);
        check((uapi16_accept_flag_t) -1 > 0 && (uapi16_gpt_flag_t) -1 > 0);
        check((uapi16_validity_t) -1 > 0);

        /* A set of flags is as wide as a flag, and has no sign. */
        check_eq(sizeof(uapi16_add_flags_t), sizeof(uapi16_add_flag_t));
        check_eq(sizeof(uapi16_accept_flags_t), sizeof(uapi16_accept_flag_t));
        check_eq(sizeof(uapi16_gpt_flags_t), sizeof(uapi16_gpt_flag_t));
        check((uapi16_add_flags_t) -1 > 0 && (uapi16_accept_flags_t) -1 > 0);
        check((uapi16_gpt_flags_t) -1 > 0);

        /* The token of a file is as wide and has no sign, and 0 is none. */
        check_eq(sizeof(uapi16_inode_token_t), 8);
        check((uapi16_inode_token_t) -1 > 0);
        check_eq(UAPI16_INODE_TOKEN_NONE, 0);

        /* A UUID is as large as its constant says, and aligned as the
         * larger of its two members is. So is a hash. */
        check_eq(sizeof(uapi16_uuid_t), UAPI16_UUID_SIZE);
        check_eq(_Alignof(uapi16_uuid_t), _Alignof(uint64_t));
        check_eq(sizeof(uapi16_sha256_digest_t), UAPI16_SHA256_SIZE);
        check_eq(_Alignof(uapi16_sha256_digest_t), _Alignof(uint64_t));

        /* The constants of the format: the byte that starts a record, the
         * longest name of a file object, and the name of a manifest next to
         * what it describes, which ends in a dot and the name of one in its
         * tree. */
        check_eq(UAPI16_RECORD_SEPARATOR, 0x1e);
        check_eq(UAPI16_NAME_MAX, 4095);
        check_str(UAPI16_FILE_NAME_SUFFIX, "." UAPI16_FILE_NAME);
}

int main(int argc, char *argv[]) {
        static const struct {
                const char *name;
                void (*run)(void);
        } tests[] = {
                { "example", test_example },
                { "report", test_report },
                { "options", test_options },
                { "misuse", test_misuse },
                { "walk", test_walk },
                { "extended attributes", test_walk_xattrs },
                { "error pointers", test_error_pointers },
                { "error messages", test_error_messages },
                { "names", test_names },
                { "unwritable names", test_unwritable_names },
                { "graceful permissions", test_graceful_permissions },
                { "graceful xattr names", test_graceful_xattr_names },
                { "changes", test_changes },
                { "errors", test_errors },
                { "too large", test_too_large },
                { "loop", test_loop },
                { "no uuid", test_no_uuid },
                { "unreadable uuid", test_unreadable_uuid },
                { "fat", test_fat },
                { "descriptors", test_descriptors },
                { "no descriptors", test_no_descriptors },
                { "signals", test_signals },
                { "fork", test_fork },
                { "scratch files", test_scratch_files },
                { "failed walks", test_failed_walks },
                { "failed sync", test_failed_sync },
                { "forks", test_forks },
                { "linked names", test_linked_names },
                { "threads", test_threads },
                { "file objects", test_file_objects },
                { "extended attribute lists", test_user_xattr_lists },
                { "header field lists", test_http_header_lists },
                { "extensions", test_extensions },
                { "contents object lists", test_contents_lists },
                { "largest numbers", test_largest_numbers },
                { "retained features", test_retained_features },
                { "roots", test_roots },
                { "root adds", test_root_adds },
                { "sorted roots", test_sorted_roots },
                { "partitions", test_partitions },
                { "repart partitions", test_repart_partitions },
                { "filled-in partitions", test_filled_in_partitions },
                { "handed-back partitions", test_handed_back_partitions },
                { "default partition flags", test_default_partition_flags },
                { "retained partition flags", test_retained_partition_flags },
                { "added objects", test_added_objects },
                { "refused objects", test_refused_objects },
                { "writer begins", test_writer_begins },
                { "records", test_records },
                { "record fields", test_record_fields },
                { "no order", test_no_order },
                { "complete", test_complete },
                { "incomplete", test_incomplete },
                { "incomplete trees", test_incomplete_trees },
                { "unread directories", test_unread_directories },
                { "copies", test_copies },
                { "reading", test_reading },
                { "case variants", test_case_variants },
                { "unprintable keys", test_unprintable_keys },
                { "memory", test_memory },
                { "no blocking", test_no_blocking },
                { "failed writes", test_failed_writes },
                { "refilled objects", test_refilled_objects },
                { "kept objects", test_kept_objects },
                { "manifests", test_manifests },
                { "error records", test_error_records },
                { "validity", test_validity },
                { "signatures", test_signatures },
                { "too many signatures", test_too_many_signatures },
                { "verifiers", test_verifiers },
                { "reader orders", test_reader_orders },
                { "writer verifiers", test_writer_verifiers },
                { "writer orders", test_writer_orders },
                { "contents objects", test_contents_objects },
                { "own strings", test_own_strings },
                { "wiped values", test_wiped_values },
                { "sources", test_sources },
                { "signed part", test_signed_part },
                { "signed part setters", test_signed_part_setters },
                { "writer signed part setter", test_writer_signed_part_setter },
                { "fed", test_fed },
                { "read root", test_read_root },
                { "written signed part", test_written_signed_part },
                { "second signer", test_second_signer },
                { "signing writer", test_signing_writer },
                { "unsigned finishes", test_unsigned_finishes },
                { "scratch files of a signed part", test_scratch_files_of_a_signed_part },
                { "openssl", test_openssl },
                { "sha256", test_sha256 },
                { "names and features", test_names_and_features },
                { "numbers", test_numbers },
        };
        const char *tmpdir = getenv("TMPDIR");
        char path[PATH_MAX], *name;
        _cleanup_(closep) int parent = -1;

        /* The test runs itself once more for test_forks() and
         * test_linked_names(), and such a process does only what it is
         * told. */
        if (argc == 2 && strcmp(argv[1], WITHOUT_WIPE_ON_FORK) == 0)
                return without_wipe_on_fork();
        if (argc == 2 && strcmp(argv[1], FORK_IN_THE_FIRST_CALL) == 0)
                return fork_in_the_first_call();
        if (argc == 2 && strcmp(argv[1], FIRST_CALLS_AT_ONCE) == 0)
                return first_calls_at_once();
        if (argc == 2 && strcmp(argv[1], FORK_IN_THE_FIRST_ASK) == 0)
                return fork_in_the_first_ask();
        if (argc == 2 && strcmp(argv[1], WITHOUT_TMPFILE) == 0)
                return without_tmpfile();
        if (argc == 3 && strcmp(argv[1], WITH_A_LINKED_NAME) == 0)
                return linked_name(argv[2], LINKED);
        if (argc == 3 && strcmp(argv[1], WITH_A_NAME_LEFT) == 0)
                return linked_name(argv[2], LINKED_AND_LEFT);
        if (argc == 3 && strcmp(argv[1], WITH_A_NAME_THROUGH_PROCFS) == 0)
                return linked_name(argv[2], LINKED_THROUGH_PROCFS);
        check(argc == 1);
        self_path = argv[0];

        /* What ran is said at once, also to a pipe. */
        setvbuf(stdout, NULL, _IOLBF, 0);
        snprintf(path, sizeof(path), "%s/uapi16-capi-XXXXXX", tmpdir && *tmpdir ? tmpdir : "/tmp");
        check(mkdtemp(path));
        tmp_fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        check(tmp_fd >= 0);
        check(realpath(path, tmp_path));
        name = strrchr(path, '/');
        *name++ = 0;
        parent = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        check(parent >= 0);
        null_fd = open("/dev/null", O_WRONLY | O_CLOEXEC);
        check(null_fd >= 0);

        /* The trees of the tests have a hard link. Where the temporary
         * directory can hold none, as on FAT, nothing is tested. */
        make_file(tmp_fd, "linked", "");
        if (linkat(tmp_fd, "linked", tmp_fd, "linked-too", 0) < 0) {
                check_eq(errno, EPERM);
                fprintf(stderr, "skipping every test: %s can hold no hard link\n", path);
                close(null_fd);
                close(tmp_fd);
                remove_tree(parent, name);
                return EXIT_SUCCESS;
        }
        check_eq(unlinkat(tmp_fd, "linked-too", 0), 0);
        check_eq(unlinkat(tmp_fd, "linked", 0), 0);

        for (size_t i = 0; i < ELEMENTSOF(tests); i++) {
                /* These fork and count on the child being told, which
                 * takes memory that is wiped in a child. */
                bool forks = tests[i].run == test_fork || tests[i].run == test_scratch_files ||
                             tests[i].run == test_forks;

                if (forks && !wipes_on_fork()) {
                        /* ci.yml matches the start of this line for
                         * "forks", which has two parts under a seccomp
                         * filter. */
                        fprintf(stderr, "skipping %s: no memory that is wiped in a child here, so no child is told\n",
                                tests[i].name);
                        continue;
                }
                tests[i].run();
                printf("ok %s\n", tests[i].name);
        }

        close(null_fd);
        close(tmp_fd);
        remove_tree(parent, name);
        return EXIT_SUCCESS;
}
