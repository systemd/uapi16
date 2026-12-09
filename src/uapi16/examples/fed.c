/* SPDX-License-Identifier: LGPL-2.1-or-later */

/*
 * Reads a manifest that comes in callbacks, as the write callback of a
 * download hands it over: a reader of uapi16_reader_new() is fed MANIFEST
 * in pieces of every size, from one byte to the whole manifest, and reads
 * as far as each piece takes it. Each time it checks the signature of the
 * manifest against what the reader handed to its callback, as signed.c
 * does: fed MANIFEST
 *
 * The signature is the one of the stand-in of signed.c, under the
 * mechanism "x-example", which is no signature at all, see stand_in().
 */
#define _GNU_SOURCE
/* Inode numbers and sizes of 64 bits, also where long has 32. */
#define _FILE_OFFSET_BITS 64
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <uapi16.h>

#define _cleanup_(f) __attribute__((cleanup(f)))

static void closep(int *fd) {
        if (*fd >= 0)
                close(*fd);
}

static void freep(void *p) {
        free(*(void **) p);
}

/* The mechanism of the stand-in, which no signature has. */
#define MECHANISM "x-example"

/* Counts the bytes of a piece of the signed part of the manifest into the
 * count that `userdata` is. A verifier takes the bytes themselves here. */
static int count_piece(const void *data, size_t size, void *userdata) {
        (void) data;
        *(uint64_t *) userdata += size;
        return 0;
}

/* What the stand-in makes of a signed part of `count` bytes: its length,
 * as text. That vouches for nothing. A real signature is over the signed
 * part itself, as the CMS signature that fsmanifest makes, see SIGNING in
 * fsmanifest(1). Verifying a signature, and which keys to trust, is up to
 * the caller. */
static void stand_in(uint64_t count, char ret[32]) {
        snprintf(ret, 32, "%" PRIu64 " bytes", count);
}

/* What the callbacks keep from one call of drive() to the next. */
struct verify {
        uapi16_reader *reader;
        uint64_t count;
        uapi16_file_object *object;
        uapi16_signature_object *signature;
        char expected[32];
        bool in_signatures;
        bool verified;
        /* How many file objects came, which count only once the manifest
         * is complete and its signature checked out. */
        size_t files;
};

/*
 * Reads as far as the bytes the reader was fed go, and goes on where it
 * stopped with the next call: the root and the file objects, then the
 * signature objects. Returns 0 where it needs more, 1 once the manifest is
 * complete, or a negative errno.
 */
static int drive(struct verify *v, uapi16_error **reterr_error) {
        const char *mechanism;
        const void *data;
        size_t size;
        int r;

        while (!v->in_signatures) {
                r = uapi16_reader_next(v->reader, &v->object, reterr_error);
                switch (r) {
                case -EAGAIN:
                        /* The reader needs to be fed. That stores no
                         * error, so the next call takes the same place
                         * again. */
                        return 0;
                case UAPI16_READ_ROOT:
                        break;
                case UAPI16_READ_FILE:
                        v->files++;
                        break;
                case UAPI16_READ_SIGNATURES_BEGIN:
                        /* The callback had all that the signature objects
                         * sign. */
                        stand_in(v->count, v->expected);
                        v->in_signatures = true;
                        break;
                case UAPI16_READ_END:
                        /* The manifest is complete, and it is not signed. */
                        return 1;
                default:
                        /* A negative errno, or a number that this program
                         * does not know. */
                        return r < 0 ? r : -EOPNOTSUPP;
                }
        }
        for (;;) {
                r = uapi16_reader_next_signature(v->reader, &v->signature,
                                                 reterr_error);
                if (r == -EAGAIN)
                        return 0;
                if (r < 0)
                        return r;
                if (r == UAPI16_READ_END)
                        /* The trailer was read and checked. */
                        return 1;
                if (r != UAPI16_READ_SIGNATURE)
                        return -EOPNOTSUPP;
                r = uapi16_signature_object_mechanism(v->signature, &mechanism);
                if (r < 0)
                        return r;
                /* -ENODATA says that the object carries no signature, which
                 * is a bad one, and so is one of a mechanism this program
                 * does not check. */
                r = uapi16_signature_object_data(v->signature, &data, &size);
                if (r < 0 && r != -ENODATA)
                        return r;
                if (r >= 0 && !strcmp(mechanism, MECHANISM) &&
                    size == strlen(v->expected) && !memcmp(data, v->expected, size))
                        v->verified = true;
        }
}

/*
 * What the write callback of a download does with the `size` bytes at
 * `data`: it feeds them to the reader, which takes them up to the end of
 * the record it reads, and reads what it took. Once a read needs more, the
 * reader takes more again, so the loop always moves on.
 */
static int on_data(struct verify *v, const char *data, size_t size,
                   uapi16_error **reterr_error) {
        size_t taken;
        int r;

        while (size > 0) {
                r = uapi16_reader_feed(v->reader, data, size, &taken, reterr_error);
                if (r < 0)
                        return r;
                data += taken;
                size -= taken;
                r = drive(v, reterr_error);
                if (r < 0)
                        return r;
                /* The end of the manifest comes only once the input
                 * ended. */
                if (r > 0)
                        return -EBADMSG;
        }
        return 0;
}

/* Reads the manifest `text` of `size` bytes, fed `piece` bytes at a time.
 * Returns 1 where its signature checked out, 0 where it did not, or a
 * negative errno, and how many file objects it has in `ret_files`. */
static int read_fed(const char *text, size_t size, size_t piece,
                    size_t *ret_files, uapi16_error **reterr_error) {
        /* The callback of the reader takes the count in `v` until the
         * reader is freed. */
        struct verify v = { .reader = NULL };
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *object = NULL;
        _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *signature = NULL;
        int r;

        r = uapi16_reader_new(&reader);
        if (r >= 0)
                r = uapi16_reader_set_signed_part_fn(reader, count_piece, &v.count);
        if (r < 0)
                return r;
        v.reader = reader;
        for (size_t at = 0; r >= 0 && at < size; at += piece)
                r = on_data(&v, text + at, size - at < piece ? size - at : piece,
                            reterr_error);
        /* Once the download is done. */
        if (r >= 0)
                r = uapi16_reader_feed_end(reader);
        if (r >= 0)
                r = drive(&v, reterr_error);
        object = v.object;
        signature = v.signature;
        if (r < 0)
                return r;
        /* drive() returns 1 at the end, and 0 for a reader that waits for
         * more, which none does once its input ended. */
        if (r == 0)
                return -EIO;
        *ret_files = v.files;
        return v.verified;
}

int main(int argc, char *argv[]) {
        _cleanup_(closep) int fd = -1;
        _cleanup_(freep) char *text = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *error = NULL;
        size_t files = 0, size, most;
        struct stat st;
        int r = 0;

        if (argc != 2) {
                fprintf(stderr, "usage: %s MANIFEST\n", argv[0]);
                return 2;
        }
        fd = open(argv[1], O_RDONLY | O_CLOEXEC);
        if (fd < 0 || fstat(fd, &st) < 0) {
                perror(argv[1]);
                return 1;
        }
        size = (size_t) st.st_size;
        text = malloc(size ? size : 1);
        if (!text || read(fd, text, size) != (ssize_t) size) {
                fprintf(stderr, "%s: can't read it\n", argv[1]);
                return 1;
        }
        /* An empty file is read once as well, and is no manifest. */
        most = size > 0 ? size : 1;
        for (size_t piece = 1; r >= 0 && piece <= most; piece++) {
                r = read_fed(text, size, piece, &files, &error);
                if (r == 0) {
                        fprintf(stderr, "fed %zu bytes at a time: no signature checked out\n", piece);
                        return 1;
                }
        }
        if (r < 0) {
                fprintf(stderr, "%s: %s", argv[1], strerror(-r));
                if (error && uapi16_error_manifest_problem(error))
                        fprintf(stderr, ", %s",
                                uapi16_manifest_problem_name(uapi16_error_manifest_problem(error)));
                fputc('\n', stderr);
                return 1;
        }
        printf("fed in pieces of 1 to %zu bytes: the signature checked out\n", size);
        printf("file objects: %zu\n", files);
        return 0;
}
