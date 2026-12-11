/* SPDX-License-Identifier: LGPL-2.1-or-later */

/*
 * Reads a manifest in an event loop: a child writes MANIFEST into a pipe a
 * byte at a time, and the reader reads from the end of the pipe that does
 * not block, as far as it comes, whenever epoll says there is something.
 * Its verifier judges each signature object of the stand-in inside the
 * read that hands it out, and the reader ends the manifest only where one
 * checked out: epoll MANIFEST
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
#include <sys/epoll.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <uapi16.h>

#include "escape.h"

#define _cleanup_(f) __attribute__((cleanup(f)))

/* The mechanism of the stand-in, which no signature has. */
#define MECHANISM "x-example"

static void closep(int *fd) {
        if (*fd >= 0)
                close(*fd);
}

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

/* Judges a signature of the stand-in against the count of count_piece(),
 * which `userdata` is, as signed.c does. A check that takes time runs here
 * all the same: a local check of a signature takes milliseconds. */
static int judge(const uapi16_signature_object *signature, void *userdata,
                 uapi16_verdict_t *ret_verdict) {
        const void *data;
        char expected[32];
        size_t size;
        int r;

        stand_in(*(const uint64_t *) userdata, expected);
        r = uapi16_signature_object_data(signature, &data, &size);
        /* -ENODATA says that the object carries no signature, which is a
         * bad one. *ret_verdict holds UAPI16_VERDICT_BAD already. */
        if (r < 0 && r != -ENODATA)
                return r;
        if (r >= 0 && size == strlen(expected) && !memcmp(data, expected, size))
                *ret_verdict = UAPI16_VERDICT_VERIFIED;
        return 0;
}

/* The verifier: count_piece() takes the signed part, and judge() judges the
 * signature objects of the stand-in against what it counted. */
static const uapi16_verifier_ops_t ops = {
        .signed_part = count_piece,
        .verify = judge,
};

static const char *const mechanisms[] = { MECHANISM };

/* What the loop keeps from one call of drive() to the next. */
struct verify {
        uapi16_reader *reader;
        uint64_t count;
        uapi16_file_object *object;
        uapi16_signature_object *signature;
        /* The names of the file objects, which count only once the
         * manifest was read to its end and its signature checked out. */
        char **names;
        size_t n_names;
};

/* Notes the name of the file object the reader read last. */
static int stage(struct verify *v) {
        const char *name;
        char **names;
        int r;

        r = uapi16_file_object_name(v->object, &name);
        if (r < 0)
                return r;
        names = realloc(v->names, (v->n_names + 1) * sizeof(*names));
        if (!names)
                return -ENOMEM;
        v->names = names;
        v->names[v->n_names] = strdup(name);
        if (!v->names[v->n_names])
                return -ENOMEM;
        v->n_names++;
        return 0;
}

/*
 * Reads as far as the input goes, and goes on where it stopped with the
 * next call: the root and the file objects, then the signature objects.
 * Returns 0 where it needs more input, 1 once the manifest was read to its
 * end and a signature checked out, or a negative errno.
 */
static int drive(struct verify *v, uapi16_error **reterr_error) {
        bool in_signatures = v->signature != NULL;
        int r;

        while (!in_signatures) {
                r = uapi16_reader_next(v->reader, &v->object, reterr_error);
                switch (r) {
                case -EAGAIN:
                        /* Nothing more is there yet. That stores no error,
                         * so the next call takes the same `reterr_error`
                         * again. */
                        return 0;
                case UAPI16_READ_ROOT:
                        break;
                case UAPI16_READ_FILE:
                        r = stage(v);
                        if (r < 0)
                                return r;
                        break;
                case UAPI16_READ_SIGNATURES_BEGIN:
                        /* The signature objects come one at a time now, and
                         * the verifier judges each of the stand-in. */
                        in_signatures = true;
                        break;
                default:
                        /* A negative errno, also -ENOKEY at the end of a
                         * manifest without a signature, or a number that
                         * this program does not know. */
                        return r < 0 ? r : -EOPNOTSUPP;
                }
        }
        for (;;) {
                r = uapi16_reader_next_signature(v->reader, &v->signature,
                                                 reterr_error);
                if (r == -EAGAIN)
                        return 0;
                /* Also -EKEYREJECTED at the trailer, where no verdict
                 * checked out. */
                if (r < 0)
                        return r;
                if (r == UAPI16_READ_END)
                        /* The trailer was read, and a signature checked
                         * out. */
                        return 1;
                if (r != UAPI16_READ_SIGNATURE)
                        return -EOPNOTSUPP;
        }
}

/* Writes the file `path` into `fd` a byte at a time, slowly. */
static int write_slowly(const char *path, int fd) {
        static const struct timespec pause = { .tv_nsec = 20000 };
        _cleanup_(closep) int in = open(path, O_RDONLY | O_CLOEXEC);
        char byte;
        ssize_t n;

        if (in < 0)
                return -errno;
        while ((n = read(in, &byte, 1)) > 0) {
                if (write(fd, &byte, 1) != 1)
                        return -errno;
                nanosleep(&pause, NULL);
        }
        return n < 0 ? -errno : 0;
}

int main(int argc, char *argv[]) {
        /* The reader borrows the end of the pipe until it is freed, and its
         * verifier takes the count in `v` until then. */
        _cleanup_(closep) int from = -1, epfd = -1;
        struct verify v = { .reader = NULL };
        _cleanup_(uapi16_reader_freep) uapi16_reader *reader = NULL;
        _cleanup_(uapi16_file_object_freep) uapi16_file_object *object = NULL;
        _cleanup_(uapi16_signature_object_freep) uapi16_signature_object *signature = NULL;
        _cleanup_(uapi16_error_freep) uapi16_error *error = NULL;
        struct epoll_event event = { .events = EPOLLIN };
        int ends[2], status, r;
        pid_t child;

        if (argc != 2) {
                fprintf(stderr, "usage: %s MANIFEST\n", argv[0]);
                return 2;
        }
        if (pipe2(ends, O_CLOEXEC) < 0) {
                perror("pipe2");
                return 1;
        }
        child = fork();
        if (child < 0) {
                perror("fork");
                return 1;
        }
        if (child == 0) {
                close(ends[0]);
                _exit(write_slowly(argv[1], ends[1]) < 0 ? 1 : 0);
        }
        close(ends[1]);
        from = ends[0];

        /* The reader reads what the pipe has, and never waits for more. */
        r = fcntl(from, F_SETFL, fcntl(from, F_GETFL) | O_NONBLOCK);
        /* Making the reader reads nothing, so it is made before anything is
         * there. Its verifier takes the signed part, so it needs no callback
         * of its own. */
        if (r >= 0)
                r = uapi16_reader_open(from, &reader, &error);
        if (r >= 0)
                r = uapi16_reader_set_verifier(reader, mechanisms, 1, &ops, sizeof(ops), &v.count);
        epfd = epoll_create1(EPOLL_CLOEXEC);
        event.data.fd = from;
        if (r >= 0 && (epfd < 0 || epoll_ctl(epfd, EPOLL_CTL_ADD, from, &event) < 0))
                r = -errno;
        v.reader = reader;
        /* The end of the input needs nothing of its own: once the writer
         * closed the pipe, the reader reads its end, and the trailer was the
         * last record, or the manifest is cut. */
        while (r >= 0) {
                if (epoll_wait(epfd, &event, 1, -1) < 0) {
                        if (errno == EINTR)
                                continue;
                        r = -errno;
                        break;
                }
                r = drive(&v, &error);
                if (r != 0)
                        break;
        }
        object = v.object;
        signature = v.signature;
        /* The reader and the end of the pipe go before the writer is waited
         * for: a writer that has more to write than the pipe takes would
         * wait for a reader that is gone. Without one, its write fails with
         * EPIPE, or SIGPIPE ends it. */
        reader = uapi16_reader_free(reader);
        v.reader = NULL;
        close(from);
        from = -1;
        /* The error of the reader is the one that counts: the writer fails
         * as well once the reader is gone. */
        if (waitpid(child, &status, 0) < 0) {
                if (r >= 0)
                        r = -errno;
        } else if (r >= 0 && (!WIFEXITED(status) || WEXITSTATUS(status) != 0)) {
                fprintf(stderr, "the writer of the pipe failed\n");
                r = -EIO;
        }
        if (r >= 0) {
                printf("the signature checked out\n");
                /* Only now do the file objects count. */
                for (size_t i = 0; i < v.n_names; i++) {
                        fputs_escaped(v.names[i], stdout);
                        putchar('\n');
                }
        } else {
                fprintf(stderr, "%s: %s", argv[1], strerror(-r));
                if (error && uapi16_error_manifest_problem(error))
                        fprintf(stderr, ", %s",
                                uapi16_manifest_problem_name(uapi16_error_manifest_problem(error)));
                fputc('\n', stderr);
        }
        for (size_t i = 0; i < v.n_names; i++)
                free(v.names[i]);
        free(v.names);
        return r >= 0 ? 0 : 1;
}
