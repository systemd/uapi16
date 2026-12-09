#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# Installs the C library of uapi16: the shared library with its links, the
# static library, uapi16.h, uapi16.pc and the man pages. build.sh builds
# the two libraries. With --disable-shared it installs the static library alone,
# for programs that link it, such as those that cgo builds, as libpathrs's
# install.sh does with the same option.

set -eu

usage() {
	cat <<EOF
usage: $0 [--prefix=DIR] [--libdir=DIR] [--includedir=DIR]
       [--pkgconfigdir=DIR] [--mandir=DIR] [--builddir=DIR]
       [--disable-shared]

Installs libuapi16.so.VERSION with the links libuapi16.so.0 and
libuapi16.so, libuapi16.a, uapi16.h, uapi16.pc and the man pages of
section 3, with a file for each name that a page describes, which
sources the page.

  --prefix=DIR        where to install [/usr/local]
  --libdir=DIR        the libraries [PREFIX/lib]
  --includedir=DIR    the header [PREFIX/include]
  --pkgconfigdir=DIR  uapi16.pc [LIBDIR/pkgconfig]
  --mandir=DIR        the man pages, in MANDIR/man3 [PREFIX/share/man]
  --builddir=DIR      where build.sh put the two libraries
                      [\${CARGO_TARGET_DIR:-target}/release]
  --disable-shared    install no shared library, only libuapi16.a,
                      uapi16.h, uapi16.pc and the man pages.
                      uapi16.pc has what a static link needs in Libs
                      then, and not in Libs.private, so pkg-config
                      gives it without --static, which cgo does not
                      pass. A libuapi16.so that an earlier install
                      left in LIBDIR is what -luapi16 links, though,
                      and this leaves it there, so remove it first.

DESTDIR, if it is set, is put in front of every directory that is
installed to.
EOF
}

# CDPATH is where cd looks for a directory first, and it says where it went
# if it found it there. It has no say here.
here=$(CDPATH= cd -P -- "$(dirname -- "$0")" && pwd)

prefix=/usr/local
libdir=
includedir=
pkgconfigdir=
mandir=
builddir=${CARGO_TARGET_DIR:-target}/release
with_shared=yes
for argument; do
	case $argument in
	--prefix=*) prefix=${argument#*=} ;;
	--libdir=*) libdir=${argument#*=} ;;
	--includedir=*) includedir=${argument#*=} ;;
	--pkgconfigdir=*) pkgconfigdir=${argument#*=} ;;
	--mandir=*) mandir=${argument#*=} ;;
	--builddir=*) builddir=${argument#*=} ;;
	--disable-shared) with_shared= ;;
	-h | --help)
		usage
		exit 0
		;;
	*)
		usage >&2
		exit 1
		;;
	esac
done
libdir=${libdir:-$prefix/lib}
includedir=${includedir:-$prefix/include}
pkgconfigdir=${pkgconfigdir:-$libdir/pkgconfig}
mandir=${mandir:-$prefix/share/man}
destdir=${DESTDIR:-}

fail() {
	echo "$0: $*" >&2
	exit 1
}

# A path as uapi16.pc has it: with a backslash before a space, which is how
# pkg-config reads a path with a space in it, and how meson writes one.
pc_path() {
	printf '%s\n' "$1" | sed 's/ /\\ /g'
}

shared=$builddir/libuapi16.so
static=$builddir/libuapi16.a
libs=$builddir/libuapi16.libs
for built in ${with_shared:+"$shared"} "$static" "$libs"; do
	[ -f "$built" ] || fail "$built is missing, build.sh builds it"
done
[ -f "$here/man/libuapi16.3" ] || fail "$here/man has no man pages"

# The version of the crate is the version of the file of the shared
# library and of uapi16.pc.
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' "$here/Cargo.toml" | head -n 1)
[ -n "$version" ] || fail "$here/Cargo.toml has no version"

# The name the shared library was linked with is the name of its first
# link. A shared library that cargo built has none, and no symbol versions
# either.
if [ -n "$with_shared" ]; then
	command -v readelf > /dev/null || fail "readelf is missing, which reads the name of $shared"
	soname=$(readelf -d "$shared" | sed -n 's/.*(SONAME).*\[\(.*\)\]/\1/p')
	[ -n "$soname" ] || fail "$shared has no SONAME: build.sh did not link it"
fi

# What a program that links the static library links as well, as rustc
# listed it when it built the library. pkg-config gives what is in
# Libs.private with --static alone, for a program that links the static
# library where the shared one is there as well. Where it is not, every
# program links the static library, and needs it in Libs.
static_libs=$(cat "$libs")
if [ -n "$with_shared" ]; then
	pc_libs="Libs: -L\${libdir} -luapi16
Libs.private: $static_libs"
else
	pc_libs="Libs: -L\${libdir} -luapi16 $static_libs"
fi

install -d "$destdir$libdir" "$destdir$includedir" "$destdir$pkgconfigdir" "$destdir$mandir/man3"
if [ -n "$with_shared" ]; then
	install -m 0755 "$shared" "$destdir$libdir/libuapi16.so.$version"
	ln -sf "libuapi16.so.$version" "$destdir$libdir/$soname"
	ln -sf "libuapi16.so.$version" "$destdir$libdir/libuapi16.so"
fi
install -m 0644 "$static" "$destdir$libdir/libuapi16.a"
install -m 0644 "$here/uapi16.h" "$destdir$includedir/uapi16.h"
cat > "$destdir$pkgconfigdir/uapi16.pc" <<EOF
# SPDX-License-Identifier: LGPL-2.1-or-later

prefix=$(pc_path "$prefix")
libdir=$(pc_path "$libdir")
includedir=$(pc_path "$includedir")

Name: uapi16
Description: Builds UAPI.16 file manifests of trees of files, and reads and writes them record by record
URL: https://github.com/systemd/uapi16
Version: $version
Cflags: -I\${includedir}
$pc_libs
EOF
chmod 0644 "$destdir$pkgconfigdir/uapi16.pc"

# A page describes each name of its NAME line, the functions and types of
# an object or of a family of functions. man finds it under each of them
# through a file of that name that sources it.
for page in "$here"/man/*.3; do
	base=$(basename "$page" .3)
	install -m 0644 "$page" "$destdir$mandir/man3/$base.3"
	for name in $(sed -n '/^\.SH NAME$/{n;s/ \\- .*//;s/,//g;p;q;}' "$page"); do
		[ "$name" != "$base" ] || continue
		printf '.so man3/%s.3\n' "$base" > "$destdir$mandir/man3/$name.3"
		chmod 0644 "$destdir$mandir/man3/$name.3"
	done
done
