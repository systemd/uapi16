/* SPDX-License-Identifier: LGPL-2.1-or-later */

/*
 * Writes a manifest with a signature object over what the writer handed to
 * its callback, then reads it back with a verifier that checks the
 * signature against the signed part: signed MANIFEST
 *
 * The library reads and writes signature objects, and hands over the bytes
 * they sign, the signed part. It neither makes nor verifies a signature:
 * a stand-in does both here, under the mechanism "x-example", and is no
 * signature at all, see stand_in(). But it takes the verdicts of the
 * verifier of its caller: the writer writes no signature that the verifier
 * doesn't take, and the reader ends the manifest only where one checked
 * out.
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

/* What the stand-in keeps of the signed part of a manifest: how many bytes
 * it has. Its verifier says what it judged where `say` is set. */
struct stand_in {
        uint64_t count;
        bool say;
};

/* Counts the bytes of a piece of the signed part of the manifest into the
 * struct stand_in that `userdata` is. A signer or a verifier takes the
 * bytes themselves here. */
static int count_piece(const void *data, size_t size, void *userdata) {
        struct stand_in *s = userdata;

        (void) data;
        s->count += size;
        return 0;
}

/* What the stand-in makes of a signed part of `count` bytes: its length,
 * as text. That vouches for nothing. A real signer signs the signed part
 * itself, as fsmanifest does with CMS, see SIGNING in fsmanifest(1).
 * Verifying a signature, and which keys to trust, is up to the caller. */
static void stand_in(uint64_t count, char ret[32]) {
        snprintf(ret, 32, "%" PRIu64 " bytes", count);
}

/* Judges a signature of the stand-in: its data has to be the length of the
 * signed part that count_piece() counted, as text. That vouches for
 * nothing. A real verifier checks a real signature, as fsmanifest check
 * does a CMS signature, and with keys it trusts. *ret_verdict holds
 * UAPI16_VERDICT_BAD when this starts, and only UAPI16_VERDICT_VERIFIED
 * counts. */
static int judge(const uapi16_signature_object *signature, void *userdata,
                 uapi16_verdict_t *ret_verdict) {
        const struct stand_in *s = userdata;
        const char *mechanism;
        const void *data;
        char expected[32];
        size_t size;
        int r;

        stand_in(s->count, expected);
        r = uapi16_signature_object_data(signature, &data, &size);
        /* -ENODATA says that the object carries no signature, which is a
         * bad one. */
        if (r < 0 && r != -ENODATA)
                return r;
        if (r >= 0 && size == strlen(expected) && !memcmp(data, expected, size))
                *ret_verdict = UAPI16_VERDICT_VERIFIED;
        if (s->say) {
                r = uapi16_signature_object_mechanism(signature, &mechanism);
                if (r < 0)
                        return r;
                /* The mechanism is the manifest's, as anything in the
                 * signature object is. */
                fputs("a signature by ", stdout);
                fputs_escaped(mechanism, stdout);
                printf(": %s\n", *ret_verdict == UAPI16_VERDICT_VERIFIED ? "good" : "bad");
        }
        return 0;
}

/* The mechanisms the verifiers judge. A signature object of another one
 * reaches neither, and never counts. */
static const char *const mechanisms[] = { MECHANISM };

/* The verifier of the reader: count_piece() takes the signed part, and
 * judge() judges against what it counted. */
static const uapi16_verifier_ops_t reader_ops = {
        .signed_part = count_piece,
        .verify = judge,
};

/* The verifier of the writer judges what the signer made against what the
 * callback of the writer counted, so it needs no signed_part of its own. */
static const uapi16_verifier_ops_t writer_ops = {
        .verify = judge,
};

static int write_signed(const char *path, uapi16_error **reterr_error) {
        static const uapi16_sha256_digest_t hello = { .bytes = {
                0x2c, 0xf2, 0x4d, 0xba, 0x5f, 0xb0, 0xa3, 0x0e,
                0x26, 0xe8, 0x3b, 0x2a, 0xc5, 0xb9, 0xe2, 0x9e,
                0x1b, 0x16, 0x1e, 0x5c, 0x1f, 0xa7, 0x42, 0x5e,
                0x73, 0x04, 0x33, 0x62, 0x93, 0x8b, 0x98, 0x24
        } };
        /* The writer borrows the descriptor until it is freed, and its
         * callbacks take the stand-in until then. So both are declared
         * first, and go last. */
        _cleanup_(closep) int fd = -1;
        struct stand_in signer = { .count = 0 };
        _cleanup_(uapi16_writer_freep) uapi16_writer *writer = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *file = NULL;
        _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *signature = NULL;
        char data[32];
        int r;

        fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (fd < 0)
                return -errno;

        /* Making the writer writes nothing. It hands the bytes the signature
         * objects sign to count_piece() as it writes them. The verifier comes
         * next: the writer writes a signature object only where judge() takes
         * it. The root NULL is a new one: the manifest records the default
         * features, which record sizes and hashes, and declares the code point
         * order. Beginning the manifest writes it, and hands it to
         * count_piece(). */
        r = uapi16_writer_open(fd, &writer, reterr_error);
        if (r < 0)
                return r;
        r = uapi16_writer_set_signed_part_fn(writer, count_piece, &signer);
        if (r < 0)
                return r;
        r = uapi16_writer_set_verifier(writer, mechanisms, 1, &writer_ops,
                                       sizeof(writer_ops), &signer);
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
        stand_in(signer.count, data);
        r = uapi16_signature_object_new(MECHANISM, &signature);
        if (r >= 0)
                r = uapi16_signature_object_set_key(signature, "an example key",
                                                    strlen("an example key"));
        if (r >= 0)
                r = uapi16_signature_object_set_data(signature, data, strlen(data));
        /* No file object can follow a signature object. judge() takes it
         * first: one it doesn't take fails with -EKEYREJECTED, and is not
         * written. */
        if (r >= 0)
                r = uapi16_writer_write_signature(writer, signature, reterr_error);
        /* The trailer ends the manifest. */
        if (r >= 0)
                r = uapi16_writer_finish(writer, reterr_error);
        return r;
}

/* The names of the file objects the reader read, which count only once
 * the manifest was read to its end and a signature checked out. */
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
         * verifier takes the stand-in until then. So both are declared
         * first, and go last. */
        _cleanup_(closep) int fd = -1;
        struct stand_in verifier = { .say = true };
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *o = NULL;
        _cleanup_(free_names) struct names names = { .n_names = 0 };
        int r;

        fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0)
                return -errno;
        /* Making the reader reads nothing. Its verifier takes the bytes the
         * signature objects sign, so it needs no callback of its own. */
        r = uapi16_reader_open(fd, &reader, reterr_error);
        if (r < 0)
                return r;
        /* The end of the manifest depends on a signature of the stand-in
         * now. */
        r = uapi16_reader_set_verifier(reader, mechanisms, 1, &reader_ops,
                                       sizeof(reader_ops), &verifier);
        if (r < 0)
                return r;

        /* The root comes first, then the file objects. One object serves
         * the whole loop: each call clears it and fills it again, and the
         * root leaves it as it is. Nothing the reader hands out is checked
         * against a signature yet, so the names are kept and not used. */
        for (;;) {
                r = uapi16_reader_next(reader, &o, reterr_error);
                /* -ENOKEY: no signature of the stand-in came, and
                 * -EKEYREJECTED: none checked out. Either ends the reader. */
                if (r < 0)
                        return r;
                if (r == UAPI16_READ_END)
                        break;
                if (r == UAPI16_READ_FILE) {
                        const char *name;

                        r = uapi16_file_object_name(o, &name);
                        if (r >= 0)
                                r = keep(&names, name);
                        if (r < 0)
                                return r;
                }
                /* UAPI16_READ_ROOT, and UAPI16_READ_SIGNATURES_BEGIN, after
                 * which the next call passes over the signature objects, and
                 * judge() judges them. A later library can return a number
                 * that this program does not know, which goes the same
                 * way. */
        }
        /* The trailer was read, and a signature checked out: only now do the
         * file objects count. */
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
