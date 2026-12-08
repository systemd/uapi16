/* SPDX-License-Identifier: LGPL-2.1-or-later */

/*
 * Writes a manifest with a signature object over what the writer handed to
 * its callback, then reads it back and checks the signature against what
 * the reader handed to its callback: signed MANIFEST
 *
 * The library reads and writes signature objects, and hands over the bytes
 * they sign, the signed part. It neither makes nor verifies a signature:
 * a stand-in does both here, under the mechanism "x-example", and is no
 * signature at all, see stand_in().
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
#include <unistd.h>

#include <uapi16.h>

#include "escape.h"

#define _cleanup_(f) __attribute__((cleanup(f)))

/* The mechanism of the stand-in, which no signature has. The library takes
 * any. */
#define MECHANISM "x-example"

static void closep(int *fd) {
        if (*fd >= 0)
                close(*fd);
}

/* Counts the bytes of a piece of the signed part of the manifest into the
 * count that `userdata` is. A signer or a verifier takes the bytes
 * themselves here. */
static int count_piece(const void *data, size_t size, void *userdata) {
        (void) data;
        *(uint64_t *) userdata += size;
        return 0;
}

/* What the stand-in makes of a signed part of `count` bytes: its length,
 * as text. That vouches for nothing. A real signer signs the signed part
 * itself, as fsmanifest does with CMS, see SIGNING in fsmanifest(1).
 * Verifying a signature, and which keys to trust, is up to the caller. */
static void stand_in(uint64_t count, char ret[32]) {
        snprintf(ret, 32, "%" PRIu64 " bytes", count);
}

static int write_signed(const char *path, uapi16_error **reterr_error) {
        static const uapi16_sha256_digest_t hello = { .bytes = {
                0x2c, 0xf2, 0x4d, 0xba, 0x5f, 0xb0, 0xa3, 0x0e,
                0x26, 0xe8, 0x3b, 0x2a, 0xc5, 0xb9, 0xe2, 0x9e,
                0x1b, 0x16, 0x1e, 0x5c, 0x1f, 0xa7, 0x42, 0x5e,
                0x73, 0x04, 0x33, 0x62, 0x93, 0x8b, 0x98, 0x24
        } };
        /* The writer borrows the descriptor until it is freed, and its
         * callback takes the count until then. So both are declared first,
         * and go last. */
        _cleanup_(closep) int fd = -1;
        uint64_t count = 0;
        _cleanup_(uapi16_writer_freep) uapi16_writer *writer = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *file = NULL;
        _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *signature = NULL;
        char data[32];
        int r;

        fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (fd < 0)
                return -errno;

        /* Making the writer writes nothing. It hands the bytes the signature
         * objects sign to count_piece() as it writes them. The root NULL is a
         * new one: the manifest records the default features, which record
         * sizes and hashes, and declares the code point order. Beginning the
         * manifest writes it, and hands it to count_piece(). */
        r = uapi16_writer_open(fd, &writer, reterr_error);
        if (r < 0)
                return r;
        r = uapi16_writer_set_signed_part_fn(writer, count_piece, &count);
        if (r < 0)
                return r;
        r = uapi16_writer_begin(writer, NULL, reterr_error);
        if (r < 0)
                return r;
        r = uapi16_file_object_new("hello.txt", &file, reterr_error);
        if (r < 0)
                return r;
        /* The size and the hash of the data of the file, "hello". */
        r = uapi16_file_object_set_size(file, 5);
        if (r >= 0)
                r = uapi16_file_object_set_sha256(file, &hello);
        if (r >= 0)
                r = uapi16_writer_write_file(writer, file, reterr_error);
        if (r < 0)
                return r;

        /* The callback had every record up to here, which is what the
         * signature objects sign: no signature object and no trailer is
         * any part of it. */
        stand_in(count, data);
        r = uapi16_signature_object_new(MECHANISM, &signature);
        if (r >= 0)
                r = uapi16_signature_object_set_key(signature, "an example key",
                                                    strlen("an example key"));
        if (r >= 0)
                r = uapi16_signature_object_set_data(signature, data, strlen(data));
        /* No file object can follow a signature object. */
        if (r >= 0)
                r = uapi16_writer_write_signature(writer, signature, reterr_error);
        /* The trailer ends the manifest. */
        if (r >= 0)
                r = uapi16_writer_finish(writer, reterr_error);
        return r;
}

/* The names of the file objects the reader read, which count only once
 * the manifest is complete and a signature checked out. */
struct names {
        char **names;
        size_t n_names;
};

static void free_names(struct names *n) {
        for (size_t i = 0; i < n->n_names; i++)
                free(n->names[i]);
        free(n->names);
}

/* Keeps the name `name`. */
static int keep(struct names *n, const char *name) {
        char **names = realloc(n->names, (n->n_names + 1) * sizeof(*names));

        if (!names)
                return -ENOMEM;
        n->names = names;
        n->names[n->n_names] = strdup(name);
        if (!n->names[n->n_names])
                return -ENOMEM;
        n->n_names++;
        return 0;
}

static int read_signed(const char *path, uapi16_error **reterr_error) {
        /* The reader borrows the descriptor until it is freed, and its
         * callback takes the count until then. So both are declared first,
         * and go last. */
        _cleanup_(closep) int fd = -1;
        uint64_t count = 0;
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *o = NULL;
        _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *s = NULL;
        _cleanup_(free_names) struct names names = { .n_names = 0 };
        char expected[32];
        bool verified = false;
        int r;

        fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0)
                return -errno;
        /* The reader hands the bytes the signature objects sign to
         * count_piece() as it reads them. Making it reads nothing. */
        r = uapi16_reader_open(fd, &reader, reterr_error);
        if (r < 0)
                return r;
        r = uapi16_reader_set_signed_part_fn(reader, count_piece, &count);
        if (r < 0)
                return r;

        /* The root comes first, then the file objects. One object serves
         * the whole loop: each call clears it and fills it again, and the
         * root leaves it as it is. Nothing the reader hands out is checked
         * against a signature yet, so the names are kept and not used. */
        r = uapi16_reader_next(reader, &o, reterr_error);
        if (r < 0)
                return r;
        if (r != UAPI16_READ_ROOT) {
                fprintf(stderr, "uapi16_reader_next() returned %d first\n", r);
                return -EBADMSG;
        }
        while ((r = uapi16_reader_next(reader, &o, reterr_error)) ==
               UAPI16_READ_FILE) {
                const char *name;

                r = uapi16_file_object_name(o, &name);
                if (r >= 0)
                        r = keep(&names, name);
                if (r < 0)
                        return r;
        }
        if (r < 0)
                return r;
        if (r == UAPI16_READ_END) {
                /* The trailer was read: the manifest is complete, and not
                 * signed, which a caller that verifies refuses. */
                fprintf(stderr, "no signature object: the manifest is not signed\n");
                return -EBADMSG;
        }
        /* A later library can return a number that this program does not
         * know, which is an error here. */
        if (r != UAPI16_READ_SIGNATURES_BEGIN) {
                fprintf(stderr,
                        "uapi16_reader_next() returned %d, which this program "
                        "does not know\n",
                        r);
                return -EOPNOTSUPP;
        }

        /* UAPI16_READ_SIGNATURES_BEGIN: signature objects follow, and the
         * callback had all that they sign. That is the start of the
         * manifest, up to the first of them. */
        stand_in(count, expected);

        while ((r = uapi16_reader_next_signature(reader, &s, reterr_error)) ==
               UAPI16_READ_SIGNATURE) {
                const char *mechanism;
                const void *data;
                size_t size;
                bool good;

                r = uapi16_signature_object_mechanism(s, &mechanism);
                if (r < 0)
                        return r;
                /* -ENODATA says that the object carries no signature, which
                 * is a bad one, and so is one of a mechanism this program
                 * does not check. */
                r = uapi16_signature_object_data(s, &data, &size);
                if (r < 0 && r != -ENODATA)
                        return r;
                good = r >= 0 && !strcmp(mechanism, MECHANISM) &&
                       size == strlen(expected) && !memcmp(data, expected, size);
                /* The mechanism is the manifest's, as anything in the
                 * signature object is. */
                fputs("a signature by ", stdout);
                fputs_escaped(mechanism, stdout);
                printf(": %s\n", good ? "good" : "bad");
                verified = verified || good;
        }
        if (r < 0)
                return r;
        /* UAPI16_READ_END: the trailer was read and checked, and the
         * manifest is complete. Any other number is one that this program
         * does not know. */
        if (r != UAPI16_READ_END) {
                fprintf(stderr,
                        "uapi16_reader_next_signature() returned %d, which "
                        "this program does not know\n",
                        r);
                return -EOPNOTSUPP;
        }
        /* A manifest whose signatures are all bad is refused as one that
         * is not signed is. */
        if (!verified) {
                fprintf(stderr, "no signature checked out\n");
                return -EBADMSG;
        }
        /* Only now do the file objects count: the reader can refuse a
         * manifest after its first signature object still. */
        for (size_t i = 0; i < names.n_names; i++) {
                fputs_escaped(names.names[i], stdout);
                putchar('\n');
        }
        return 0;
}

int main(int argc, char *argv[]) {
        _cleanup_(uapi16_error_freep) uapi16_error *error = NULL;
        int r;

        if (argc != 2) {
                fprintf(stderr, "usage: %s MANIFEST\n", argv[0]);
                return 2;
        }
        r = write_signed(argv[1], &error);
        if (r >= 0)
                r = read_signed(argv[1], &error);
        if (r < 0) {
                fprintf(stderr, "%s: %s", argv[1], strerror(-r));
                if (error && uapi16_error_manifest_problem(error))
                        fprintf(stderr, ", %s",
                                uapi16_manifest_problem_name(uapi16_error_manifest_problem(error)));
                fputc('\n', stderr);
                return 1;
        }
        return 0;
}
