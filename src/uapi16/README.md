# uapi16

uapi16 reads, checks and writes [UAPI.16 file manifests][spec].

A file manifest describes a tree of files. It is a JSON text sequence as
RFC 7464 defines it. The first object describes the root of the tree,
and says whether the manifest lists every file of it. An object for each
file that the manifest lists follows, with its name, its type, its size,
its hash, its owner, its mode and its modification time. Signature
objects can follow the file objects, and a trailer object ends the
manifest.

uapi16 can:

- read a manifest and check every object against the rules of the
  specification,
- write a manifest and check it the same way,
- keep the fields a vendor adds to an object, named in the style of
  `x<Vendor>Foobar`, and write them back with their values as they were
  written, but for the whitespace between their tokens,
- list where the data of a file can be taken from, a file next to the
  manifest, a URL or the manifest itself, and say for each what to read,
  what to check it against, and what to decode and cut out of it,
- build a manifest from the file objects a tool makes, in any order, for
  example while it writes a file system image,
- build the manifest of a tree of files on the host, which it reads
  through descriptors.

A manifest is read one record at a time. Memory use does not grow with
the size of the manifest. Building a large manifest takes room on disk
instead of memory.

Three checks are up to the caller: whether a manifest declares the
order of its file objects (RootObject::order), whether it lists every
file of its tree (RootObject::complete) and whether an object may be
used at a given time (check_validity).

Signature objects are read and written, but not verified or made: the
library hands the bytes they sign to the caller, as it reads or writes
them, and the caller verifies or signs them. A reader counts the
verdicts of the caller's verifier, so that it ends a manifest only where
a signature checked out, and takes 16 signature objects at most. A
writer writes no more, and refuses to finish without a signature what it
handed to a signer, and a signature the caller's verifier didn't take.
The data of the files is read by the caller: uapi16 opens no file a
manifest points to, fetches no URL and decodes nothing. A reader checks
the literals a manifest carries as far as that takes no decoding.

uapi16 reads JSON with serde_json. If another crate in the same build
turns on serde_json's arbitrary_precision feature, numbers are read
differently, see the crate documentation.

uapi16 supports Linux 5.10 or newer, the minimum baseline of systemd. It
does not build for any other system, Android included. uapi16 needs Rust
1.85 or newer. Some of its dependencies need a newer Rust in later
releases, such as sha2 from version 0.11.1 on. With an older Rust, use
resolver 3, the default of edition 2024, so that cargo picks versions
that build, or pin such a dependency, for example with
`cargo update -p sha2 --precise 0.11.0`.

Before 1.0, a release may change the API in ways that break callers,
also one within a minor version, such as 0.2.1 after 0.2.0.

## Building a manifest

ManifestOptions says what a manifest records, and makes the
ManifestWriter that takes the file objects it lists. create_at() makes
one that writes to a new file, add_tree() walks a directory and
everything below it, and finish() writes the manifest:

```rust
use std::fs::File;
use std::path::Path;
use uapi16::{AddFlags, Features, ManifestOptions};

let esp = File::open("/efi")?;
let out_dir = File::open("/var/lib/manifests")?;
let writer = ManifestOptions::new()
    .features(Features::DEFAULT | Features::MTIME)
    .create_at(&out_dir, Path::new("esp.manifest"))?;
let (_, report) = writer.add_tree(&esp, AddFlags::NONE)?.finish()?;
println!("{} files, {} bytes", report.files(), report.bytes());
```

The new file appears once the whole manifest is written.
examples/mkmanifest.rs is a program that does this for the directory
and the file it is given:

    cargo run --example mkmanifest -- /efi esp.manifest

A tool that builds an image writes the manifest while it does: it gives
the writer the root with add_root() and a file object for every file
with add_object(), in any order, and finish() writes the manifest.

## C library

With the feature capi, the crate is also a C library, libuapi16. It
builds manifests, reads and writes them record by record, and lists the
sources of the data of the files they describe. uapi16.h declares its
functions and says what each of them does. What holds for all of them
is at its top. The man pages in man/ say the same, as they are
generated from the comments of uapi16.h, and install.sh installs them.
`man libuapi16` describes the library and lists the pages of its
objects.

So can a release of the C library: it can take away a function or
change how it is called. libuapi16.sym moves such a function to the node
of that release, so a program that was built against an earlier release
fails to find it instead of calling it the old way.

examples/ has eight programs that use it:

- generate.c writes the manifest of a directory.
- listing.c writes the manifest of a store from the records a tool has
  of its files.
- build.c copies a tree into an image and writes the manifest of the
  image while it does.
- assemble.c builds an image from a manifest and the files next to it,
  which it opens and hashes itself, as the sources of each file say. As
  the specification asks of a tool that builds a file system, it refuses
  a manifest that does not declare the code point order or that is not
  complete.
- sorted.c writes a manifest record by record, in the order of the
  manifest.
- signed.c writes a manifest with a signature object over what the
  writer hands to its callback, which a verifier checks before the
  writer writes it, and reads it back with a verifier, which the reader
  hands the signed part and the signature. Its signature is a stand-in
  under the mechanism x-example, which vouches for nothing: a real signer
  signs the signed part itself, as fsmanifest does with CMS, and a real
  verifier checks a real signature with keys of its own.
- epoll.c reads a manifest in an event loop, from a pipe that does not
  block, as far as each byte that comes takes it, and judges the
  signature in the read that hands it out.
- fed.c feeds a reader a manifest in pieces, as the write callback of a
  download hands it over.

They print names and mechanisms with fputs_escaped() of escape.h, which
escapes control characters: a name can have those of C1, and a mechanism
any but NUL, and a terminal takes them as commands.

tests/capi.sh builds and runs them.

build.sh builds the static library with cargo and links the shared one
from it with the C compiler. install.sh installs both with uapi16.h,
uapi16.pc and the man pages:

    ./build.sh
    ./install.sh --prefix=/usr

build.sh works from any directory of the tree. Its default --builddir
is in the target directory of cargo. install.sh looks in target/release
below the current directory, or in the release directory of
CARGO_TARGET_DIR where that is set. So run it from the top of the crate,
or pass --builddir. In the repository the scripts are
src/uapi16/build.sh and src/uapi16/install.sh, and the top is the top of
the repository. Both list their options with --help.

A program that uses the library gets the flags for it from pkg-config:

    cc -o program program.c $(pkg-config --cflags --libs uapi16)

install.sh --disable-shared installs no shared library, only the static
one with uapi16.h, uapi16.pc and the man pages. uapi16.pc then has what
a static link needs in Libs, so the same flags link the static library,
also for a build that runs pkg-config without --static, as cgo does. A
libuapi16.so that an earlier full install left in the libdir is what
-luapi16 links, though, and install.sh leaves it there, so remove it
first.

## License

LGPL-2.1-or-later, see LICENSE.

[spec]: https://uapi-group.org/specifications/specs/file_manifest/
