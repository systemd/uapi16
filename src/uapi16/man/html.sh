#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# html.sh DIR PAGE...: renders the man pages PAGE... as HTML with mandoc
# into DIR, each as NAME.SECTION.html, and writes DIR/index.html, which
# lists them. CI renders the pages of the C library and the one of
# fsmanifest, and the workflow Pages publishes them.
#
# A reference to one of the pages, or to a name on the NAME line of one,
# links to its HTML page, and a reference to a page of section 2 or 3
# links to man7.org, where the Linux man-pages project has them. Each name
# on a NAME line gets an HTML page of its own, which sends the browser on
# to the page, as man finds the page under each of its names.

set -eu

if [ $# -lt 2 ]; then
	echo "usage: $0 DIR PAGE..." >&2
	exit 1
fi
command -v mandoc > /dev/null || {
	echo "$0: mandoc is missing" >&2
	exit 1
}
mkdir -p "$1"
out=$(CDPATH='' cd -P -- "$1" && pwd)
shift
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for page; do
	cp "$page" "$work/"
done
cd "$work"

# The names on the NAME line of a page, and what the line says after them,
# as HTML.
names() {
	sed -n '/^\.SH NAME$/{n;s/ \\- .*//;s/,//g;p;q;}' "$1"
}
summary() {
	sed -n '/^\.SH NAME$/{n;s/.* \\- //;s/\\-/-/g;s/\\e/\\/g;s/&/\&amp;/g;s/</\&lt;/g;s/>/\&gt;/g;p;q;}' "$1"
}

# NAME.SECTION of each page and of each name of one, which a reference
# links to here.
for page; do
	file=${page##*/}
	base=${file%.*}
	section=${file##*.}
	echo "$file"
	for name in $(names "$file"); do
		[ "$name" != "$base" ] || continue
		echo "$name.$section"
		cat > "$out/$name.$section.html" <<EOF
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="refresh" content="0; url=$file.html">
<link rel="canonical" href="$file.html">
<title>$name($section)</title>
</head>
<body>
<p><a href="$file.html">$base($section)</a> describes $name.</p>
</body>
</html>
EOF
	done
done > "$work/.here"

# mandoc renders a reference of man(7), .BR name (section), as
# <b>name</b>(section), and links none of them.
for page; do
	file=${page##*/}
	mandoc -T html "$file" > "$work/.html"
	awk -v here="$work/.here" '
	BEGIN {
		while ((getline name < here) > 0)
			local[name] = 1
	}
	{
		rest = $0
		line = ""
		while (match(rest, /<b>[A-Za-z0-9_.-]+<\/b>\([1-9][a-z]*\)/)) {
			ref = substr(rest, RSTART, RLENGTH)
			name = ref
			sub(/^<b>/, "", name)
			sub(/<\/b>.*/, "", name)
			section = ref
			sub(/.*\(/, "", section)
			sub(/\)$/, "", section)
			if ((name "." section) in local)
				href = name "." section ".html"
			else if (section ~ /^[23]/)
				href = "https://man7.org/linux/man-pages/man" substr(section, 1, 1) "/" name "." section ".html"
			else
				href = ""
			if (href != "")
				ref = "<a class=\"Xr\" href=\"" href "\">" ref "</a>"
			line = line substr(rest, 1, RSTART - 1) ref
			rest = substr(rest, RSTART + RLENGTH)
		}
		print line rest
	}' "$work/.html" > "$out/$file.html"
done

{
	cat <<EOF
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Man pages of uapi16</title>
</head>
<body>
<h1>Man pages of uapi16</h1>
<dl>
EOF
	for page; do
		file=${page##*/}
		printf '<dt><a href="%s.html">%s(%s)</a></dt>\n<dd>%s</dd>\n' \
			"$file" "${file%.*}" "${file##*.}" "$(summary "$file")"
	done
	cat <<EOF
</dl>
</body>
</html>
EOF
} > "$out/index.html"
