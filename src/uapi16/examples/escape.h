/* SPDX-License-Identifier: LGPL-2.1-or-later */

/*
 * How the programs of examples/ print the strings of a manifest: with
 * fputs_escaped(). A name can have the control characters of C1, U+0080 to
 * U+009F, and a string such as a mechanism any but NUL. A terminal takes
 * them as commands, such as ones that set its title or clear it. So such a
 * string goes to a terminal with them escaped, as uapi16_error_message()
 * has them: \u{1b}, \u{7f} or \u{9b}, and \t, \n and \r.
 */
#ifndef UAPI16_EXAMPLES_ESCAPE_H
#define UAPI16_EXAMPLES_ESCAPE_H

#include <stdio.h>

/* Writes the string `s` to `f`, with its control characters escaped: those
 * of C0, delete and those of C1, and the backslash, so that an escape in
 * the string reads as no escape. The strings of a manifest are UTF-8, where
 * a character of C1 is the byte 0xc2 and one of 0x80 to 0x9f. */
static inline void fputs_escaped(const char *s, FILE *f) {
        for (const unsigned char *p = (const unsigned char *) s; *p; p++) {
                if (*p == '\\')
                        fputs("\\\\", f);
                else if (*p == '\t')
                        fputs("\\t", f);
                else if (*p == '\n')
                        fputs("\\n", f);
                else if (*p == '\r')
                        fputs("\\r", f);
                else if (*p < 0x20 || *p == 0x7f)
                        fprintf(f, "\\u{%x}", *p);
                else if (*p == 0xc2 && p[1] >= 0x80 && p[1] <= 0x9f)
                        fprintf(f, "\\u{%x}", *++p);
                else
                        fputc(*p, f);
        }
}

#endif
