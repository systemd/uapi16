/* SPDX-License-Identifier: LGPL-2.1-or-later */

/*
 * Builds an image from a manifest and the files next to it, as a mkfs tool
 * does for an option like --manifest: assemble SOURCE-DIR IMAGE-DIR, with
 * the manifest on standard input.
 *
 * The image is a new directory here. It stands in for the file system a
 * tool makes. The library says where the data of a file can be taken from
 * and how to check it, and the tool opens, reads and hashes it itself.
 */
#define _GNU_SOURCE
/* Inode numbers and sizes of 64 bits, also where long has 32. */
#define _FILE_OFFSET_BITS 64
#include <errno.h>
#include <fcntl.h>
#include <linux/openat2.h>
#include <search.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include <uapi16.h>

#include "escape.h"

#define _cleanup_(f) __attribute__((cleanup(f)))

/* What the tool takes: files below SOURCE-DIR, a part of one or all of it,
 * and data that the manifest carries. It fetches nothing and decodes
 * nothing, and it takes no data that no hash covers. */
#define ACCEPT (UAPI16_ACCEPT_FILE | UAPI16_ACCEPT_LITERAL | UAPI16_ACCEPT_RANGE | UAPI16_ACCEPT_CUT)

/* What every name of a file has to say the same about it, as the file
 * object of one of its names says it: its type, mode, owner, modification
 * time, size, hash and the target of a symbolic link. `has` says which of
 * the fields the object has, a bit each. */
struct shared {
        uint32_t type, mode, uid, gid;
        uint64_t mtime, size;
        uapi16_sha256_digest_t sha256;
        void *target;
        size_t target_size;
        unsigned has;
};

enum {
        HAS_MODE = 1u << 0,
        HAS_UID = 1u << 1,
        HAS_GID = 1u << 2,
        HAS_MTIME = 1u << 3,
        HAS_SIZE = 1u << 4,
        HAS_SHA256 = 1u << 5,
        HAS_TARGET = 1u << 6,
};

/* The first name of a file with several, by its token in the manifest,
 * and what its file object says about the file. */
struct link {
        uapi16_inode_token_t token;
        char *name;
        struct shared shared;
};

/* A file below SOURCE-DIR that holds the data of several files, a pack,
 * which the tool checked as a whole: the inode, its size and its hash. */
struct pack {
        dev_t dev;
        ino_t ino;
        uint64_t size;
        uapi16_sha256_digest_t sha256;
};

/* What the tool keeps while it reads the manifest. */
struct assembly {
        int source_fd;
        int image_fd;
        /* The first names of files with several, as struct link. */
        void *links;
        /* The packs that were checked, as struct pack. */
        void *packs;
        /* Why the last source of a file that the tool takes was refused,
         * where the file has no source it can take. */
        uapi16_refused_t refused;
};

static void closep(int *fd) {
        if (*fd >= 0)
                close(*fd);
}

static int compare_links(const void *link, const void *other) {
        const struct link *x = link, *y = other;

        return x->token < y->token ? -1 : x->token > y->token;
}

static void free_link(void *node) {
        struct link *link = node;

        free(link->name);
        free(link->shared.target);
        free(link);
}

/* Reads what the names of the file of `object` share into `s`. A getter of
 * a field the object does not have fails with -ENODATA. */
static int read_shared(const uapi16_file_object *object, struct shared *s) {
        const void *target;
        int r;

        *s = (struct shared) { .has = 0 };
        r = uapi16_file_object_type(object, &s->type);
        if (r < 0)
                return r;
        if (uapi16_file_object_mode(object, &s->mode) >= 0)
                s->has |= HAS_MODE;
        if (uapi16_file_object_uid(object, &s->uid) >= 0)
                s->has |= HAS_UID;
        if (uapi16_file_object_gid(object, &s->gid) >= 0)
                s->has |= HAS_GID;
        if (uapi16_file_object_mtime_nsec(object, &s->mtime) >= 0)
                s->has |= HAS_MTIME;
        if (uapi16_file_object_size(object, &s->size) >= 0)
                s->has |= HAS_SIZE;
        if (uapi16_file_object_sha256(object, &s->sha256) >= 0)
                s->has |= HAS_SHA256;
        if (uapi16_file_object_symlink_target(object, &target, &s->target_size) >= 0) {
                /* malloc(0) may return NULL, and an empty target is one. */
                s->target = malloc(s->target_size + 1);
                if (!s->target)
                        return -ENOMEM;
                memcpy(s->target, target, s->target_size);
                s->has |= HAS_TARGET;
        }
        return 0;
}

/* The name of the first field that `x` and `y` say something else of, or
 * NULL where they agree on all of them. */
static const char *shared_differs(const struct shared *x, const struct shared *y) {
        unsigned both = x->has & y->has;

        if (x->type != y->type)
                return "type";
        if ((x->has ^ y->has) & HAS_MODE || (both & HAS_MODE && x->mode != y->mode))
                return "mode";
        if ((x->has ^ y->has) & HAS_UID || (both & HAS_UID && x->uid != y->uid))
                return "uid";
        if ((x->has ^ y->has) & HAS_GID || (both & HAS_GID && x->gid != y->gid))
                return "gid";
        if ((x->has ^ y->has) & HAS_MTIME || (both & HAS_MTIME && x->mtime != y->mtime))
                return "mTimeNSec";
        if ((x->has ^ y->has) & HAS_SIZE || (both & HAS_SIZE && x->size != y->size))
                return "size";
        if ((x->has ^ y->has) & HAS_SHA256 ||
            (both & HAS_SHA256 && memcmp(&x->sha256, &y->sha256, sizeof(x->sha256)) != 0))
                return "sha256";
        if ((x->has ^ y->has) & HAS_TARGET ||
            (both & HAS_TARGET &&
             (x->target_size != y->target_size || memcmp(x->target, y->target, x->target_size) != 0)))
                return "target";
        return NULL;
}

static int compare_packs(const void *pack, const void *other) {
        const struct pack *x = pack, *y = other;

        if (x->dev != y->dev)
                return x->dev < y->dev ? -1 : 1;
        if (x->ino != y->ino)
                return x->ino < y->ino ? -1 : 1;
        if (x->size != y->size)
                return x->size < y->size ? -1 : 1;
        return memcmp(&x->sha256, &y->sha256, sizeof(x->sha256));
}

static int write_all(int fd, const void *data, size_t size) {
        const char *p = data;

        while (size > 0) {
                ssize_t n = write(fd, p, size);

                if (n < 0 && errno == EINTR)
                        continue;
                if (n <= 0)
                        return n < 0 ? -errno : -EIO;
                p += n;
                size -= (size_t) n;
        }
        return 0;
}

/* Fails with -EBADMSG unless the computation `sha256` comes to `expected`. */
static int check_hash(uapi16_sha256_context *sha256, const uapi16_sha256_digest_t *expected) {
        uapi16_sha256_digest_t digest;
        int r;

        r = uapi16_sha256_context_finish(sha256, &digest);
        if (r < 0)
                return r;
        return memcmp(&digest, expected, sizeof(digest)) == 0 ? 0 : -EBADMSG;
}

/* Reads the file source `s` from `in` as its plan says, and writes the data
 * to `out`: the stored bytes from stored_offset on, stored_size of them,
 * all of which have the hash stored_sha256, and in them the data from
 * cut_offset on, data_size bytes with the hash data_sha256. A size the
 * mask does not have reaches to the end of the file. Where the stored
 * bytes were checked before, `checked`, only the data is read. If this
 * fails, what `out` got is not the data of the file. */
static int copy_planned(int in, const uapi16_source_t *s, bool checked, int out) {
        _cleanup_(uapi16_sha256_context_freep) uapi16_sha256_context *stored = NULL;
        _cleanup_(uapi16_sha256_context_freep) uapi16_sha256_context *data = NULL;
        static char buffer[1 << 16];
        uint64_t at = checked ? s->cut_offset : 0, end = UINT64_MAX, data_end = UINT64_MAX;
        int r;

        if (s->mask & UAPI16_SOURCE_HAS_STORED_SIZE)
                end = s->stored_size;
        if (s->mask & UAPI16_SOURCE_HAS_DATA_SIZE) {
                if (s->data_size > UINT64_MAX - s->cut_offset)
                        return -EBADMSG;
                data_end = s->cut_offset + s->data_size;
        }
        if (!checked && (s->mask & UAPI16_SOURCE_HAS_STORED_SHA256)) {
                r = uapi16_sha256_context_new(&stored);
                if (r < 0)
                        return r;
        }
        if (s->mask & UAPI16_SOURCE_HAS_DATA_SHA256) {
                r = uapi16_sha256_context_new(&data);
                if (r < 0)
                        return r;
        }
        /* Past the data, only the hash of the stored bytes needs them. */
        if (!stored && data_end < end)
                end = data_end;

        while (at < end) {
                size_t want = end - at < sizeof(buffer) ? (size_t) (end - at) : sizeof(buffer);
                ssize_t n = pread(in, buffer, want, (off_t) (s->stored_offset + at));
                uint64_t from, to;

                if (n < 0 && errno == EINTR)
                        continue;
                if (n < 0)
                        return -errno;
                if (n == 0)
                        break;
                if (stored) {
                        r = uapi16_sha256_context_update(stored, buffer, (size_t) n);
                        if (r < 0)
                                return r;
                }
                /* The part of the data in what was read. */
                from = s->cut_offset > at ? s->cut_offset : at;
                to = at + (uint64_t) n;
                if (to > data_end)
                        to = data_end;
                if (from < to) {
                        if (data) {
                                r = uapi16_sha256_context_update(data, buffer + (from - at), (size_t) (to - from));
                                if (r < 0)
                                        return r;
                        }
                        r = write_all(out, buffer + (from - at), (size_t) (to - from));
                        if (r < 0)
                                return r;
                }
                at += (uint64_t) n;
        }

        /* A file that ended too early, or that has another hash. */
        if ((end != UINT64_MAX && at < end) || (data_end != UINT64_MAX && at < data_end))
                return -EBADMSG;
        if (stored) {
                r = check_hash(stored, &s->stored_sha256);
                if (r < 0)
                        return r;
        }
        return data ? check_hash(data, &s->data_sha256) : 0;
}

/* Copies the data of the file source `s` to `out`. */
static int copy_file(struct assembly *a, const uapi16_source_t *s, int out) {
        _cleanup_(closep) int in = -1;
        struct open_how how = {
                .flags = O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC,
                .resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
        };
        struct pack key, *pack;
        struct stat st;
        uint64_t size;
        int r;

        /* Below SOURCE-DIR and nowhere else, whatever the name is, and
         * through no symbolic link: one that someone planted there could
         * have the tool read what they can't. A FIFO there can't block the
         * open. */
        do
                in = (int) syscall(SYS_openat2, a->source_fd, s->file, &how, sizeof(how));
        while (in < 0 && (errno == EINTR || errno == EAGAIN));
        if (in < 0)
                return -errno;

        /* A regular file that is long enough for the data, and as long as
         * the manifest says where it says that. */
        if (fstat(in, &st) < 0)
                return -errno;
        if (!S_ISREG(st.st_mode))
                return -EINVAL;
        size = (uint64_t) st.st_size;
        if (s->offset > size)
                return -EBADMSG;
        if ((s->mask & UAPI16_SOURCE_HAS_DATA_SIZE) && s->data_size > size - s->offset)
                return -EBADMSG;
        if ((s->mask & UAPI16_SOURCE_HAS_ORIGINAL_SIZE) && s->original_size != size)
                return -EBADMSG;

        /* A source that is cut out of all of a file that only has a hash as
         * a whole is a part of a pack. The tool checks a pack once, and then
         * reads only the parts, as it trusts SOURCE-DIR not to change while
         * it runs. A tool that can't trust that hashes the pack every time,
         * or copies it first. */
        if (!(s->flags & UAPI16_SOURCE_FLAG_CUT) || !(s->mask & UAPI16_SOURCE_HAS_STORED_SHA256))
                return copy_planned(in, s, false, out);
        key = (struct pack) {
                .dev = st.st_dev,
                .ino = st.st_ino,
                .size = size,
                .sha256 = s->stored_sha256,
        };
        if (tfind(&key, &a->packs, compare_packs))
                return copy_planned(in, s, true, out);
        r = copy_planned(in, s, false, out);
        if (r < 0)
                return r;
        pack = malloc(sizeof(*pack));
        if (!pack)
                return -ENOMEM;
        *pack = key;
        if (!tsearch(pack, &a->packs, compare_packs)) {
                free(pack);
                return -ENOMEM;
        }
        return 0;
}

/* Makes the regular file `object` in the image, from the first of its
 * sources that the tool can take. */
static int place_file(struct assembly *a, const uapi16_file_object *object, const char *name) {
        _cleanup_(closep) int out = -1;
        uapi16_source_t s;
        uint64_t mtime, start;
        size_t cursor = 0, length;
        uint32_t mode;
        int r;

        /* Sources of kinds the tool doesn't take are passed over. One of a
         * kind it takes says why the tool can't take it, if it can't, such
         * as an encoding it doesn't decode. */
        a->refused = UAPI16_REFUSED_NONE;
        for (;;) {
                r = uapi16_file_object_next_source(object, ACCEPT, &cursor, &s, sizeof(s));
                if (r < 0)
                        return r;
                if (r == 0)
                        return -EOPNOTSUPP;
                if (s.refused == UAPI16_REFUSED_NONE)
                        break;
                a->refused = s.refused;
        }
        a->refused = UAPI16_REFUSED_NONE;

        out = openat(a->image_fd, name,
                     O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                     0600);
        if (out < 0)
                return -errno;

        if (s.kind == UAPI16_SOURCE_KIND_LITERAL) {
                /* The manifest carries the data, which is in no encoding
                 * here, and the reader has checked it against the hash of
                 * the object. Without a size it reaches to the end of the
                 * literal. */
                start = s.stored_offset + s.cut_offset;
                if (start > s.literal_size)
                        return -EBADMSG;
                length = s.literal_size - (size_t) start;
                if (s.mask & UAPI16_SOURCE_HAS_DATA_SIZE) {
                        if (s.data_size > length)
                                return -EBADMSG;
                        length = (size_t) s.data_size;
                }
                r = write_all(out, (const char *) s.literal + start, length);
        } else
                r = copy_file(a, &s, out);
        if (r < 0)
                return r;

        /* A getter of a field the object does not have fails with -ENODATA. */
        if (uapi16_file_object_mode(object, &mode) >= 0 &&
            fchmod(out, mode) < 0)
                return -errno;
        if (uapi16_file_object_mtime_nsec(object, &mtime) >= 0) {
                struct timespec times[2] = {
                        { .tv_nsec = UTIME_OMIT },
                        { .tv_sec = (time_t) (mtime / 1000000000),
                          .tv_nsec = (long) (mtime % 1000000000) },
                };

                if (futimens(out, times) < 0)
                        return -errno;
        }
        return 0;
}

/* Makes the file `object` in the image. */
static int place(struct assembly *a, const uapi16_file_object *object) {
        const void *target;
        char buffer[4096];
        uapi16_inode_token_t token;
        const char *name;
        uint32_t type;
        size_t size;
        int r;

        r = uapi16_file_object_name(object, &name);
        if (r >= 0)
                r = uapi16_file_object_type(object, &type);
        if (r < 0)
                return r;

        /* -ENODATA says that the file has no other name. */
        if (uapi16_file_object_inode_token(object, &token) >= 0) {
                struct link key = { .token = token }, *link;
                void *found = tfind(&key, &a->links, compare_links);
                struct shared shared;
                const char *differs;

                /* The reader does not compare the objects that share a
                 * token. A later name becomes a link to the first one, and
                 * its sources are not read, so it has to say the same
                 * about the file as the first name, which was checked:
                 * else a name declared as a regular file with a hash could
                 * become a link to a symbolic link, or to other data. */
                r = read_shared(object, &shared);
                if (r < 0) {
                        free(shared.target);
                        return r;
                }
                if (found) {
                        /* A later name of a file that is there already. */
                        link = *(struct link **) found;
                        differs = shared_differs(&link->shared, &shared);
                        free(shared.target);
                        if (differs) {
                                fputc('\'', stderr);
                                fputs_escaped(link->name, stderr);
                                fputs("' and '", stderr);
                                fputs_escaped(name, stderr);
                                fprintf(stderr, "' share an inode token but not their %s\n", differs);
                                return -EBADMSG;
                        }
                        return linkat(a->image_fd, link->name,
                                      a->image_fd, name, 0) < 0 ? -errno : 0;
                }
                link = malloc(sizeof(*link));
                if (!link) {
                        free(shared.target);
                        return -ENOMEM;
                }
                link->token = token;
                link->shared = shared;
                link->name = strdup(name);
                if (!link->name || !tsearch(link, &a->links, compare_links)) {
                        free_link(link);
                        return -ENOMEM;
                }
        }

        switch (type) {
        case S_IFDIR:
                return mkdirat(a->image_fd, name, 0700) < 0 ? -errno : 0;
        case S_IFREG:
                return place_file(a, object, name);
        case S_IFLNK:
                /* No NUL ends the target. -ENODATA says that the manifest
                 * does not carry it. */
                r = uapi16_file_object_symlink_target(object, &target, &size);
                if (r < 0)
                        return r == -ENODATA ? -EOPNOTSUPP : r;
                if (size >= sizeof(buffer))
                        return -EOPNOTSUPP;
                memcpy(buffer, target, size);
                buffer[size] = 0;
                return symlinkat(buffer, a->image_fd, name) < 0 ? -errno : 0;
        default:
                /* This image holds no device nodes, FIFOs or sockets. */
                return -EOPNOTSUPP;
        }
}

int main(int argc, char *argv[]) {
        _cleanup_(closep) int source_fd = -1;
        _cleanup_(closep) int image_fd = -1;
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *o = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *error = NULL;
        /* The root belongs to the reader. */
        const uapi16_file_object *root = NULL;
        struct assembly a = { .refused = UAPI16_REFUSED_NONE };
        uapi16_order_t order;
        uapi16_complete_t complete;
        struct timespec ts;
        uint64_t now;
        int r;

        if (argc != 3) {
                fprintf(stderr, "usage: %s SOURCE-DIR IMAGE-DIR\n", argv[0]);
                return 2;
        }
        source_fd = open(argv[1], O_PATH | O_DIRECTORY | O_CLOEXEC);
        if (source_fd < 0 || mkdir(argv[2], 0700) < 0) {
                perror("assemble");
                return 1;
        }
        image_fd = open(argv[2], O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (image_fd < 0) {
                perror(argv[2]);
                return 1;
        }
        a.source_fd = source_fd;
        a.image_fd = image_fd;
        clock_gettime(CLOCK_REALTIME, &ts);
        now = (uint64_t) ts.tv_sec * 1000000 + (uint64_t) ts.tv_nsec / 1000;

        /* The reader reads its descriptor once, so the manifest can come
         * through a pipe. It borrows the descriptor and never closes it.
         * Making it reads nothing: the first read reads and checks the
         * root. */
        r = uapi16_reader_open(STDIN_FILENO, &reader, &error);
        if (r >= 0)
                r = uapi16_reader_next(reader, &o, &error);
        if (r >= 0 && r != UAPI16_READ_ROOT) {
                fprintf(stderr, "the manifest does not start with its root\n");
                return 1;
        }
        /* Three checks are the caller's, and the root answers them. The
         * loop below relies on the order, so the manifest has to declare
         * it. The image is the whole tree, so the manifest has to list all
         * of it: otherwise the tool would have to make up the directories
         * that it leaves out, which the specification says a tool that
         * builds a file system should not do. And the manifest may be used
         * now. */
        if (r >= 0)
                r = uapi16_reader_root(reader, &root);
        if (r >= 0 && (uapi16_file_object_order(root, &order) < 0 ||
                       order != UAPI16_ORDER_CODEPOINT)) {
                fprintf(stderr, "the manifest declares no code point order\n");
                return 1;
        }
        if (r >= 0 && (uapi16_file_object_complete(root, &complete) < 0 ||
                       complete != UAPI16_COMPLETE_YES)) {
                fprintf(stderr, "the manifest is not complete\n");
                return 1;
        }
        if (r >= 0)
                r = uapi16_file_object_check_validity(root, now, &error);

        /* One file object serves the whole loop, as the buffer of getline()
         * does: the first call makes it, and every later call clears it and
         * fills it again. */
        while (r >= 0) {
                /* What the call returns says what it read. */
                r = uapi16_reader_next(reader, &o, &error);
                if (r != UAPI16_READ_FILE)
                        break;

                /* The reader has checked the record: its fields, where it
                 * comes and its order. A directory comes before what is in
                 * it, so its directory is there when a file comes. */
                r = uapi16_file_object_check_validity(o, now, &error);
                if (r >= 0)
                        r = place(&a, o);
                if (r < 0 && !error) {
                        const char *name;

                        if (uapi16_file_object_name(o, &name) >= 0) {
                                fputc('\'', stderr);
                                fputs_escaped(name, stderr);
                                fputs("': ", stderr);
                        }
                }
        }
        tdestroy(a.links, free_link);
        tdestroy(a.packs, free);

        /* Signature objects follow the file objects. This tool has no use
         * for them: the next call passes over them, and checks them. */
        if (r == UAPI16_READ_SIGNATURES_BEGIN)
                r = uapi16_reader_next(reader, &o, &error);

        if (r < 0) {
                fprintf(stderr, "%s", strerror(-r));
                /* The file has no source the tool can take. */
                if (a.refused != UAPI16_REFUSED_NONE)
                        fprintf(stderr, ", the last source it takes is refused: %s",
                                uapi16_refused_name(a.refused));
                if (error) {
                        const char *path = uapi16_error_path(error);
                        const char *problem =
                                uapi16_manifest_problem_name(uapi16_error_manifest_problem(error));
                        const char *field = uapi16_error_field(error);
                        uint64_t record;

                        /* -ENODATA says that the error is about no record. */
                        if (uapi16_error_record_number(error, &record) >= 0)
                                fprintf(stderr, ", record %llu",
                                        (unsigned long long) record);
                        if (path) {
                                fputs(", file '", stderr);
                                fputs_escaped(path, stderr);
                                fputc('\'', stderr);
                        }
                        if (problem)
                                fprintf(stderr, ", %s", problem);
                        if (field)
                                fprintf(stderr, ", field %s", field);
                }
                fputc('\n', stderr);
                /* A real tool removes the image it made. */
                return 1;
        }
        /* UAPI16_READ_END: the trailer was read and checked, and the
         * manifest is not truncated. A later library can return a number
         * that this program does not know, which is an error here. */
        if (r != UAPI16_READ_END) {
                fprintf(stderr,
                        "uapi16_reader_next() returned %d, which this program "
                        "does not know\n",
                        r);
                return 1;
        }
        return 0;
}
