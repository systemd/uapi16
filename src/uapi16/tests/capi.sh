#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# Tests the C library of uapi16 as install.sh installed it:
#
#     ./build.sh
#     ./install.sh --prefix=DIR
#     tests/capi.sh DIR [COMMAND...]
#
# It checks what the shared library exports, builds tests/capi.c against
# the installed header, once with the shared and once with the static
# library, and runs both. Then it builds the programs of examples/ against
# the shared library, runs each on files it makes, and checks what they
# did. It takes the flags for that from uapi16.pc.
#
# The tests and the examples run under COMMAND if one is given, such as
# valgrind. CC is the compiler, and CFLAGS are its flags: unless they are
# set, the tests and the examples are built with the address and the
# undefined behavior sanitizer. LIBDIR is where the libraries are, if that
# is not DIR/lib.

set -eu

[ $# -ge 1 ] || {
	echo "usage: $0 DIR [COMMAND...]" >&2
	exit 1
}
prefix=$1
shift
libdir=${LIBDIR:-$prefix/lib}
# CDPATH is where cd looks for a directory first, and it says where it went
# if it found it there. It has no say here.
here=$(CDPATH= cd -P -- "$(dirname -- "$0")" && pwd)
cc=${CC:-cc}
cflags=${CFLAGS:--std=c11 -g -fsanitize=address,undefined -fno-sanitize-recover=undefined}
warnings="-Wall -Wextra -Werror"

fail() {
	echo "$0: $*" >&2
	exit 1
}

export PKG_CONFIG_PATH="$libdir/pkgconfig"
includes=$(pkg-config --cflags uapi16)
shared_libs=$(pkg-config --libs uapi16)
# The same with what the static library needs, and with the static library
# named, since a linker that finds both takes the shared one.
static_libs=$(pkg-config --static --libs uapi16 | sed 's/-luapi16/-l:libuapi16.a/')
# uapi16.pc has a backslash before a space in a path, see install.sh.
includedir=$(pkg-config --variable=includedir uapi16 | sed 's/\\ / /g')

# The shared library exports the functions uapi16.h declares, each at the
# node of the release that added it or last changed how it is called, and
# nothing else. libuapi16.sym lists each function under its node. GNU ld also lists each version node as an
# absolute symbol of its name, which is no export. lld lists none. The
# lists are sorted by their bytes, as the C locale sorts. The exports are
# sorted again once their nodes are cut off, since "@" sorts after the
# digits that a longer name can go on with.
shared=$libdir/libuapi16.so.0
[ -e "$shared" ] || fail "$shared is missing"
declared=$(sed -n '/^static /d; s/^UAPI16_NODISCARD //; s/^[a-z][^(]*[ *]\(uapi16_[a-z0-9_]*\)(.*/\1/p' \
	"$includedir/uapi16.h" | LC_ALL=C sort)
exported=$(nm -D --defined-only --with-symbol-versions "$shared" |
	sed '/ A LIBUAPI16_[0-9.]*$/d; s/^.* //' | LC_ALL=C sort)
listed=$(sed -n '/^LIBUAPI16_[0-9.]* {$/{s/ {$//;h;d;}; /^[[:space:]]*uapi16_[a-z0-9_]*;$/{s/^[[:space:]]*//;s/;$//;G;s/\n/@@/;p;}' \
	"$here/../libuapi16.sym" | LC_ALL=C sort)
[ -n "$declared" ] || fail "$includedir/uapi16.h declares no functions"
[ "$exported" = "$listed" ] || fail "$shared does not export at the nodes of libuapi16.sym:" $exported
[ "$(echo "$exported" | sed 's/@@.*//' | LC_ALL=C sort)" = "$declared" ] ||
	fail "$shared does not export what uapi16.h declares:" $exported
echo "ok symbols ($(echo "$declared" | wc -l))"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# The trees of the tests have a hard link. Where the temporary directory
# can hold none, as on FAT, nothing more is tested.
: > "$work/linked"
if ! ln "$work/linked" "$work/linked-too" 2> /dev/null; then
	echo "skipping the tests and the examples: $work can hold no hard link" >&2
	exit 0
fi
rm "$work/linked" "$work/linked-too"

# $cc, $cflags and $warnings are lists of words. What pkg-config said is
# written for a shell to read, with a backslash before a space in a path,
# so the shell reads it once more here.
#
# The test holds a call of the library in its malloc(), and looks at what
# the library frees in its free(), see capi.c. With --wrap=malloc and
# --wrap=free the linker gives everything it links into the program the
# malloc() and the free() of the test: the test itself and the static
# library. The shared library keeps those of the C library.
wrap="-Wl,--wrap=malloc -Wl,--wrap=free"
eval "\$cc \$cflags \$warnings -pthread $includes -o \"\$work/capi-shared\" \"\$here/capi.c\" \
	\$wrap $shared_libs -Xlinker -rpath -Xlinker \"\$libdir\""
eval "\$cc \$cflags \$warnings -pthread $includes -o \"\$work/capi-static\" \"\$here/capi.c\" \
	\$wrap $static_libs"

# Each test is linked with the library it is for.
needed() {
	readelf -d "$1" | grep -c 'NEEDED.*libuapi16' || true
}
[ "$(needed "$work/capi-shared")" = 1 ] || fail "capi-shared is not linked with the shared library"
[ "$(needed "$work/capi-static")" = 0 ] || fail "capi-static is linked with the shared library"

for library in shared static; do
	echo "# the $library library"
	"$@" "$work/capi-$library"
done

# The programs of examples/, built as tests/capi.c is, with the shared
# library. Each runs under COMMAND on files that are made below $work, and
# what it printed and wrote is checked. assemble takes what build made, so
# build comes first, and epoll and fed read what signed wrote.
examples="generate listing build assemble sorted signed epoll fed"

# Fails unless the file $1 has the lines $2, $3 and so on.
has_lines() {
	file=$1
	shift
	[ "$(cat "$file")" = "$(printf '%s\n' "$@")" ] || fail "$file has:" "$(cat "$file")"
}

# Fails unless the manifest $1 lists the file objects $2, $3 and so on, in
# that order. Each record is a line, and that of a file object has its
# name. The root has none.
lists() {
	manifest=$1
	shift
	names=$(sed -n 's/^.*"name":"\([^"]*\)".*$/\1/p' "$manifest")
	[ "$names" = "$(printf '%s\n' "$@")" ] || fail "$manifest lists:" $names
}

# Writes the manifest $1, which declares the code point order, with the
# records of the file objects $2, $3 and so on.
manifest() {
	out=$1
	shift
	{
		printf '\036%s\n' '{"mediaType":"application/vnd.uapi.16.manifest","order":"codepoint"}'
		for record in "$@"; do
			printf '\036%s\n' "$record"
		done
		printf '\036%s\n' '{"mediaType":"application/vnd.uapi.16.trailer"}'
	} > "$out"
}

# A line for every file below the directory $1, in the order of their
# names: its name and its type, the target of a symbolic link, and the
# number of names and the hash of the data of a regular file.
files() {
	(
		CDPATH= cd -- "$1"
		find . ! -name . | LC_ALL=C sort | while IFS= read -r name; do
			if [ -L "$name" ]; then
				echo "$name link to $(readlink "$name")"
			elif [ -f "$name" ]; then
				echo "$name file $(stat -c %h "$name") $(sha256sum < "$name" | cut -d ' ' -f 1)"
			else
				echo "$name $(stat -c %F "$name")"
			fi
		done
	)
}

# A line for every regular file below the directory $1, in the order of
# their names: its name, its access mode and its modification time.
attributes() {
	(CDPATH= cd -- "$1" && find . -type f -exec stat -c '%n %a %y' {} + | LC_ALL=C sort)
}

# Makes the directory $1 with a tree in it: directories, one of them
# empty, regular files with data and without, one with holes and one with
# two names, and a symbolic link. Some of the regular files have modes and
# modification times of their own. A manifest lists a/x before a-b, which
# strcmp() does not.
make_tree() {
	mkdir "$1" "$1/a" "$1/sub" "$1/sub/deeper"
	echo x > "$1/a/x"
	echo a-b > "$1/a-b"
	: > "$1/empty"
	# 1 MiB, with data at 512 KiB and holes before and after it.
	truncate -s 1M "$1/hole"
	echo hole | dd of="$1/hole" bs=4096 seek=128 conv=notrunc status=none
	echo one > "$1/one"
	ln "$1/one" "$1/sub/two"
	ln -s a/x "$1/link"
	chmod 0640 "$1/a/x"
	chmod 0755 "$1/a-b"
	touch -d 2001-02-03T04:05:06.123456789Z "$1/a/x"
	touch -d 2002-03-04T05:06:07.987654321Z "$1/one"
}

# generate writes the manifest of a tree to a new file, and says what it
# lists. It leaves out a file whose name a manifest can't hold, and it
# replaces no file.
check_generate() {
	make_tree "$work/generate-tree"
	mkfifo "$work/generate-tree/fifo"
	: > "$work/generate-tree/$(printf 'not\377utf-8')"
	"$@" "$work/generate" "$work/generate-tree" "$work" generate.manifest > "$work/generate.out" \
		2> "$work/generate.err" || fail "generate exited with $?:" "$(cat "$work/generate.err")"
	has_lines "$work/generate.out" "6 files, 4 directories, 2 others, 1048590 bytes"
	has_lines "$work/generate.err" "1 files have names a manifest can't hold and were left out"
	lists "$work/generate.manifest" a a/x a-b empty fifo hole link one sub sub/deeper sub/two
	rc=0
	"$@" "$work/generate" "$work/generate-tree" "$work" generate.manifest 2> "$work/generate.err" || rc=$?
	[ "$rc" = 1 ] || fail "generate exited with $rc for a name that is taken"
	has_lines "$work/generate.err" "generate.manifest: there is a file of that name already"
}

# listing writes the manifest of the records it has. The two names of tool
# are one file and have one token, and its data, hello, is in the store
# under the name of its hash.
check_listing() {
	"$@" "$work/listing" "$work" listing.manifest > "$work/listing.out" || fail "listing exited with $?"
	has_lines "$work/listing.out" "7 records"
	lists "$work/listing.manifest" usr usr/bin usr/bin/alias usr/bin/tool usr/libexec usr/libexec/tool
	blob=blobs/$(printf hello | sha256sum | cut -d ' ' -f 1)
	for name in usr/bin/tool usr/libexec/tool; do
		record=$(grep -F "\"name\":\"$name\"" "$work/listing.manifest")
		case $record in
		*"\"contents\":[{\"file\":\"$blob\"}]"*) ;;
		*) fail "$name does not have its data in $blob:" "$record" ;;
		esac
		case $record in
		*'"inodeToken":1,'*) ;;
		*) fail "$name does not have the token 1:" "$record" ;;
		esac
	done
}

# build copies a tree into a new directory, with the data, the names and
# the links of its files, and writes the manifest of what it copied. Its
# root has the identity build gives the file system.
check_build() {
	"$@" "$work/build" "$work/tree" "$work/build-image" > "$work/build.manifest" || fail "build exited with $?"
	[ "$(files "$work/build-image")" = "$(files "$work/tree")" ] || fail "build-image is not a copy of tree"
	lists "$work/build.manifest" a a/x a-b empty hole link one sub sub/deeper sub/two
	root=$(head -n 1 "$work/build.manifest")
	case $root in
	*'"fsLabel":"example"'*) ;;
	*) fail "the root does not have the label of build:" "$root" ;;
	esac
	case $root in
	*'"fsUUID":"6f1d0a42-9c1e-4b7a-8d33-520c7e11a905"'*) ;;
	*) fail "the root does not have the UUID of build:" "$root" ;;
	esac
}

# assemble makes the tree again from the manifest of build and the files
# build copied: the data, the names and the links of its files, and the
# access modes and the modification times of its regular files.
#
# It takes the data of a file from a part of another file as well, from a
# pack that has a hash only as a whole, and from the manifest itself, and
# passes over the sources it can't take. It refuses a file without a
# source it can take, a pack with another hash, and a file it would reach
# through a symbolic link. It refuses a later name of a file that says
# something else about the file than the first name of its token, which
# it would make a link to the first one, and a manifest that is not
# complete, whose missing directories it would have to make up.
check_assemble() {
	"$@" "$work/assemble" "$work/build-image" "$work/assemble-image" < "$work/build.manifest" ||
		fail "assemble exited with $?"
	[ "$(files "$work/assemble-image")" = "$(files "$work/tree")" ] || fail "assemble-image is not tree"
	[ "$(attributes "$work/assemble-image")" = "$(attributes "$work/tree")" ] ||
		fail "the regular files of assemble-image do not have the modes and the times of tree"

	mkdir "$work/packed"
	printf helloworld > "$work/packed/pack"
	ln -s pack "$work/packed/link"
	pack=$(printf helloworld | sha256sum | cut -d ' ' -f 1)
	llo=$(printf llo | sha256sum | cut -d ' ' -f 1)
	literal=$(printf literal | sha256sum | cut -d ' ' -f 1)
	whole="\"file\":\"pack\",\"originalSize\":10,\"originalSha256\":\"$pack\""
	manifest "$work/packed.manifest" \
		"{\"name\":\"a\",\"size\":5,\"contents\":[{$whole}]}" \
		"{\"name\":\"b\",\"size\":5,\"contents\":[{$whole,\"offset\":5}]}" \
		"{\"name\":\"c\",\"size\":3,\"sha256\":\"$llo\",\"contents\":[{\"file\":\"pack\",\"offset\":2}]}" \
		"{\"name\":\"d\",\"size\":7,\"sha256\":\"$literal\",\"contents\":[{\"literal\":\"bGl0ZXJhbA==\"}]}" \
		"{\"name\":\"e\",\"size\":10,\"sha256\":\"$pack\",\"contents\":[{\"url\":\"https://example.com/e\"},{\"file\":\"pack.gz\",\"encoding\":\"gzip\"},{\"file\":\"pack\"}]}" \
		"{\"name\":\"f\",\"type\":\"lnk\",\"contents\":[{\"literal\":\"YQ==\"}]}"
	"$@" "$work/assemble" "$work/packed" "$work/packed-image" < "$work/packed.manifest" ||
		fail "assemble exited with $? for packed.manifest"
	for file in a:hello b:world c:llo d:literal e:helloworld; do
		[ "$(cat "$work/packed-image/${file%%:*}")" = "${file#*:}" ] ||
			fail "packed-image/${file%%:*} does not have the data ${file#*:}"
	done
	[ "$(readlink "$work/packed-image/f")" = a ] || fail "packed-image/f does not link to a"

	# Each is a contents object and what assemble says of it.
	for refused in \
		"{\"file\":\"pack.gz\",\"encoding\":\"gzip\"}|Operation not supported, the last source it takes is refused: encoding" \
		"{\"file\":\"pack\",\"originalSize\":10,\"originalSha256\":\"$llo\"}|Bad message" \
		"{\"file\":\"link\",\"originalSize\":10,\"originalSha256\":\"$pack\"}|Too many levels of symbolic links"; do
		manifest "$work/refused.manifest" "{\"name\":\"a\",\"size\":5,\"contents\":[${refused%%|*}]}"
		rm -rf "$work/refused-image"
		rc=0
		"$@" "$work/assemble" "$work/packed" "$work/refused-image" < "$work/refused.manifest" \
			2> "$work/assemble.err" || rc=$?
		[ "$rc" = 1 ] || fail "assemble exited with $rc for ${refused%%|*}"
		has_lines "$work/assemble.err" "'a': ${refused#*|}"
	done

	# A regular file with the hash of hello that shares its token with a
	# symbolic link, which it would become a link to.
	hello=$(printf 'hello\n' | sha256sum | cut -d ' ' -f 1)
	target=$(printf /etc/shadow | base64)
	manifest "$work/token.manifest" \
		"{\"name\":\"aaa\",\"type\":\"lnk\",\"inodeToken\":1,\"contents\":[{\"literal\":\"$target\"}]}" \
		'{"name":"bin","type":"dir"}' \
		"{\"name\":\"bin/tool\",\"inodeToken\":1,\"size\":6,\"sha256\":\"$hello\"}"
	rc=0
	"$@" "$work/assemble" "$work/packed" "$work/token-image" < "$work/token.manifest" \
		2> "$work/assemble.err" || rc=$?
	[ "$rc" = 1 ] || fail "assemble exited with $rc for names of one token that differ"
	has_lines "$work/assemble.err" "'aaa' and 'bin/tool' share an inode token but not their type" \
		"'bin/tool': Bad message"
	if [ -e "$work/token-image/bin/tool" ] || [ -L "$work/token-image/bin/tool" ]; then
		fail "assemble made token-image/bin/tool"
	fi

	# A manifest whose root says that it lists no directory, or that it
	# may leave out any file, and that leaves out bin, which bin/tool is in.
	for complete in no-dir no; do
		printf '\036%s\n' \
			"{\"complete\":\"$complete\",\"mediaType\":\"application/vnd.uapi.16.manifest\",\"order\":\"codepoint\"}" \
			"{\"name\":\"bin/tool\",\"size\":6,\"sha256\":\"$hello\"}" \
			'{"mediaType":"application/vnd.uapi.16.trailer"}' > "$work/incomplete.manifest"
		rm -rf "$work/incomplete-image"
		rc=0
		"$@" "$work/assemble" "$work/packed" "$work/incomplete-image" < "$work/incomplete.manifest" \
			2> "$work/assemble.err" || rc=$?
		[ "$rc" = 1 ] || fail "assemble exited with $rc for a manifest whose complete is $complete"
		has_lines "$work/assemble.err" "the manifest is not complete"
	done

	# A name with control characters of C1, which a name can have, the
	# ones that start a command to the terminal and end it and the one
	# that starts a control sequence, is printed with them escaped.
	manifest "$work/c1.manifest" \
		"{\"name\":\"a\\u009d0;T\\u009c\\u009b2J\",\"size\":5,\"contents\":[{\"file\":\"pack\",\"originalSize\":10,\"originalSha256\":\"$llo\"}]}"
	rc=0
	"$@" "$work/assemble" "$work/packed" "$work/c1-image" < "$work/c1.manifest" \
		2> "$work/assemble.err" || rc=$?
	[ "$rc" = 1 ] || fail "assemble exited with $rc for a name with control characters"
	has_lines "$work/assemble.err" "'a\\u{9d}0;T\\u{9c}\\u{9b}2J': Bad message"
}

# sorted writes the records of the directories and the regular files of a
# tree as its walk comes to them, which is the order of the manifest.
check_sorted() {
	"$@" "$work/sorted" "$work/tree" > "$work/sorted.manifest" || fail "sorted exited with $?"
	lists "$work/sorted.manifest" a a/x a-b empty hole one sub sub/deeper sub/two
}

# signed writes a manifest with a signature object of its stand-in, which
# its verifier takes before the writer writes it, and reads it back with a
# verifier of the stand-in. It says what the verifier makes of the
# signature first, and the names of the file objects once the manifest
# ended with it.
check_signed() {
	"$@" "$work/signed" "$work/signed.manifest" > "$work/signed.out" || fail "signed exited with $?"
	has_lines "$work/signed.out" "a signature by x-example: good" hello.txt
}

# epoll reads the manifest of signed in an event loop, from a pipe that a
# child fills a byte at a time, and judges the signature in its verify
# callback. One whose signature doesn't check out and one without a
# signature of the stand-in fail at their trailer, and print no name. A
# manifest that fails in its first record, with more behind it than a pipe
# holds, fails with the error of the reader, and epoll does not wait for
# its child, which has more to write.
check_epoll() {
	"$@" "$work/epoll" "$work/signed.manifest" > "$work/epoll.out" || fail "epoll exited with $?"
	has_lines "$work/epoll.out" "the signature checked out" hello.txt
	sed 's/"data":"[^"]*"/"data":"AA=="/' "$work/signed.manifest" > "$work/forged.manifest"
	for manifest in forged sorted; do
		rc=0
		"$@" "$work/epoll" "$work/$manifest.manifest" > "$work/epoll.out" 2> "$work/epoll.err" || rc=$?
		[ "$rc" = 1 ] || fail "epoll exited with $rc for $manifest.manifest"
		[ ! -s "$work/epoll.out" ] || fail "epoll printed for $manifest.manifest:" "$(cat "$work/epoll.out")"
		case $manifest in
		forged) has_lines "$work/epoll.err" "$work/forged.manifest: Key was rejected by service" ;;
		sorted) has_lines "$work/epoll.err" "$work/sorted.manifest: Required key not available" ;;
		esac
	done
	{ printf '\036nothing\n\036'; head -c 200000 /dev/zero; } > "$work/broken.manifest"
	rc=0
	timeout 120 "$@" "$work/epoll" "$work/broken.manifest" > "$work/epoll.out" 2> "$work/epoll.err" || rc=$?
	[ "$rc" = 1 ] || fail "epoll exited with $rc for a manifest that fails"
	has_lines "$work/epoll.err" "$work/broken.manifest: Bad message, notJson"
}

# fed feeds the manifest of signed to a reader in pieces of every size, as
# the write callback of a download would, and its verifier checks the
# signature each time. A manifest without a signature of the stand-in
# fails at its trailer, and so does one whose signature doesn't check out.
check_fed() {
	"$@" "$work/fed" "$work/signed.manifest" > "$work/fed.out" || fail "fed exited with $?"
	size=$(($(wc -c < "$work/signed.manifest")))
	has_lines "$work/fed.out" "fed in pieces of 1 to $size bytes: the signature checked out" "file objects: 1"
	for manifest in sorted forged; do
		rc=0
		"$@" "$work/fed" "$work/$manifest.manifest" > "$work/fed.out" 2> "$work/fed.err" || rc=$?
		[ "$rc" = 1 ] || fail "fed exited with $rc for $manifest.manifest"
		[ ! -s "$work/fed.out" ] || fail "fed printed for $manifest.manifest:" "$(cat "$work/fed.out")"
	done
	has_lines "$work/fed.err" "$work/forged.manifest: Key was rejected by service"
	"$@" "$work/fed" "$work/sorted.manifest" 2> "$work/fed.err" || :
	has_lines "$work/fed.err" "$work/sorted.manifest: Required key not available"
	# An empty file is no manifest.
	: > "$work/empty.manifest"
	rc=0
	"$@" "$work/fed" "$work/empty.manifest" > "$work/fed.out" 2> "$work/fed.err" || rc=$?
	[ "$rc" = 1 ] || fail "fed exited with $rc for an empty file"
	[ ! -s "$work/fed.out" ] || fail "fed printed for an empty file:" "$(cat "$work/fed.out")"
}

echo "# the examples"
make_tree "$work/tree"
for example in $examples; do
	eval "\$cc \$cflags \$warnings $includes -o \"\$work/\$example\" \"\$here/../examples/\$example.c\" \
		$shared_libs -Xlinker -rpath -Xlinker \"\$libdir\""
	"check_$example" "$@"
	echo "ok example $example"
done
