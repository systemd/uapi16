# fsmanifest

fsmanifest is a command-line tool that generates, checks and signs
[UAPI.16 file manifests][spec].

`fsmanifest generate` writes the manifest of a directory and everything
below it to a new file:

    fsmanifest generate /efi esp.manifest

The new file appears once the whole manifest is written. A file that
exists already is an error. Without a file, or with `-` for it, the
manifest goes to standard output. A new file inside the directory is not
listed in the manifest. A file there that standard output is redirected
to is listed, so give the file instead of redirecting.

A manifest of a large tree takes room on disk while it is built, in a
file without a name next to the new file. Where its file system can't
make one, as FAT, exFAT and NFS can't, and for standard output, it is in
the directory `TMPDIR` names or, without `TMPDIR`, in /var/tmp. `TMPDIR`
has to be a trusted directory, since whoever controls it can change the
manifest.

The manifest records the default features of the specification.
`--features` takes a list of the features to record instead, in which
`default` stands for the default ones and `none` for no features:

    fsmanifest generate --features=default,mtime,user-xattr /efi esp.manifest

`--features=help` lists the names of the features and marks the default
ones. The `gpt-*` ones are for manifests of partitions, and generate
refuses them for a tree. `--cross-mounts` walks into mount points.
Without it a directory that is a mount point is recorded as an empty
directory. `--graceful` leaves out files that a manifest can't hold as
they are, such as one whose name it can't hold, and files that may not
be read, a directory with everything below it, instead of failing, and
records a file whose data may not be read without its hash.
`--only-available-features` records only the features that the file
systems provide, and leaves out a feature that one of them can't provide
for all files instead of failing, such as the DOS attributes of a file
system that is not FAT. A field that has no value a manifest can hold is
left out as well, such as a modification time before 1970. generate says
on standard error how many files and fields and which features it left
out.

`fsmanifest check` checks a manifest, in a file or on standard input
with `-`:

    fsmanifest check esp.manifest

It checks each object on its own and against the one before it. So a
name that comes twice is only sure to be found where the manifest
declares an order, and file objects that share an inode token are not
compared with each other. A manifest whose root says that it is not
complete may leave out directories. In such a manifest, a file object
that comes back to a directory after other file objects is only sure to
be found where the manifest declares an order, and so is one that is
below a file object that is not a directory or comes after file objects
below it, unless it comes right after them. It also checks that the
manifest may be used now: that its root file object is not revoked, and
that the time is inside its validity window. It does not look at the
validity of the other file objects. It verifies signatures with
`--verify`, see below.

`fsmanifest generate` signs the manifest it writes with the keys its
options name. A pkcs7 signature, as systemd makes them, is made with a
private key and its certificate in PEM:

    fsmanifest generate --private-key=key.pem --certificate=cert.pem /efi esp.manifest
    fsmanifest check --verify=cert.pem esp.manifest

`fsmanifest sign` adds signatures to a manifest that exists, such as one
that another machine generated, which has the tree but not the key:

    fsmanifest sign --private-key=key.pem --certificate=cert.pem esp.manifest esp.signed
    fsmanifest check --verify=cert.pem esp.signed

Each option of a key can be given more than once, for a signature of
each key. A signature is over everything in front of the first signature
object, so the signatures a manifest has stay valid when `fsmanifest
sign` adds more. `fsmanifest check --verify` takes certificates in PEM
for pkcs7 signatures, and trusts each on its own, as systemd and
erofs-utils do: no chain of certificates, and no time of validity of a
certificate. fsmanifest.1 has the rules a signature and a certificate
are held to. A key that signs manifests should not also sign data or
digests that others choose, as a service that signs submitted build
artifacts does, since nothing in a pkcs7 signature marks it as the
signature of a manifest.

fsmanifest exits with 0 on success and with 2 on failure. Each command
describes its options with `--help`.

fsmanifest supports Linux 5.10 or newer, the minimum baseline of
systemd. It does not build for any other system, Android included.
fsmanifest needs Rust 1.85 or newer. pkcs7 signatures need
libcrypto.so.3 of OpenSSL 3, which fsmanifest loads with dlopen() when
it signs or verifies one and doesn't link, and which its ELF note of
dlopen() names for packagers. Those of Ed25519, ML-DSA and SLH-DSA keys
need OpenSSL 3.5 or later.

## License

LGPL-2.1-or-later, see LICENSE.

[spec]: https://uapi-group.org/specifications/specs/file_manifest/
