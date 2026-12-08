/* SPDX-License-Identifier: LGPL-2.1-or-later */

/*
 * The layout of the structs that a call fills or reads with their size,
 * which never changes: the size of each and where each of its fields is, on
 * x86-64 and on i386, which CI builds for. Each ends at its last field,
 * with no padding after it, so the bytes past the struct of a library are
 * those past its last field, see HACKING.md. capi/types.rs holds Rust to the
 * same numbers.
 *
 * tests/capi.c includes it after uapi16.h, and CI compiles it after
 * uapi16.h as C99 to C23 for 64 and for 32 bits.
 */

#ifndef UAPI16_TESTS_LAYOUT_H
#define UAPI16_TESTS_LAYOUT_H

#if defined(__x86_64__) || defined(__i386__)

/* The number of x86-64, or of i386. */
#ifdef __x86_64__
#define LAYOUT_AT(x86_64, i386) (x86_64)
#else
#define LAYOUT_AT(x86_64, i386) (i386)
#endif
#define LAYOUT_SIZE(type, size) _Static_assert(sizeof(type) == (size), "the size of " #type)
#define LAYOUT_FIELD(type, field, offset) \
        _Static_assert(offsetof(type, field) == (offset), "where " #field " of " #type " is")

LAYOUT_SIZE(uapi16_source_t, LAYOUT_AT(312, 284));
LAYOUT_FIELD(uapi16_source_t, mask, 0);
LAYOUT_FIELD(uapi16_source_t, index, 8);
LAYOUT_FIELD(uapi16_source_t, kind, LAYOUT_AT(16, 12));
LAYOUT_FIELD(uapi16_source_t, flags, LAYOUT_AT(24, 20));
LAYOUT_FIELD(uapi16_source_t, refused, LAYOUT_AT(32, 28));
LAYOUT_FIELD(uapi16_source_t, file, LAYOUT_AT(40, 36));
LAYOUT_FIELD(uapi16_source_t, url, LAYOUT_AT(48, 40));
LAYOUT_FIELD(uapi16_source_t, n_http_headers, LAYOUT_AT(56, 44));
LAYOUT_FIELD(uapi16_source_t, literal, LAYOUT_AT(64, 48));
LAYOUT_FIELD(uapi16_source_t, literal_size, LAYOUT_AT(72, 52));
LAYOUT_FIELD(uapi16_source_t, encoding, LAYOUT_AT(80, 56));
LAYOUT_FIELD(uapi16_source_t, encoded_size, LAYOUT_AT(88, 60));
LAYOUT_FIELD(uapi16_source_t, encoded_sha256, LAYOUT_AT(96, 68));
LAYOUT_FIELD(uapi16_source_t, original_size, LAYOUT_AT(128, 100));
LAYOUT_FIELD(uapi16_source_t, original_sha256, LAYOUT_AT(136, 108));
LAYOUT_FIELD(uapi16_source_t, offset, LAYOUT_AT(168, 140));
LAYOUT_FIELD(uapi16_source_t, stored_offset, LAYOUT_AT(176, 148));
LAYOUT_FIELD(uapi16_source_t, stored_size, LAYOUT_AT(184, 156));
LAYOUT_FIELD(uapi16_source_t, stored_sha256, LAYOUT_AT(192, 164));
LAYOUT_FIELD(uapi16_source_t, decoded_size, LAYOUT_AT(224, 196));
LAYOUT_FIELD(uapi16_source_t, decoded_sha256, LAYOUT_AT(232, 204));
LAYOUT_FIELD(uapi16_source_t, cut_offset, LAYOUT_AT(264, 236));
LAYOUT_FIELD(uapi16_source_t, data_size, LAYOUT_AT(272, 244));
LAYOUT_FIELD(uapi16_source_t, data_sha256, LAYOUT_AT(280, 252));

LAYOUT_SIZE(uapi16_verifier_ops_t, LAYOUT_AT(16, 8));
LAYOUT_FIELD(uapi16_verifier_ops_t, signed_part, 0);
LAYOUT_FIELD(uapi16_verifier_ops_t, verify, LAYOUT_AT(8, 4));

#undef LAYOUT_FIELD
#undef LAYOUT_SIZE
#undef LAYOUT_AT

#endif /* defined(__x86_64__) || defined(__i386__) */

#endif /* UAPI16_TESTS_LAYOUT_H */
