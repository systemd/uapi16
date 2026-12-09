# uapi16

This repository holds uapi16, a Rust crate that reads, checks and
writes [UAPI.16 file manifests][spec], its C library, libuapi16, and
fsmanifest, a command-line tool that generates, checks and signs
manifests. The crate is in src/uapi16, and its README describes the
crate and the C library. The tool is in src/fsmanifest, and its README
describes its commands.

## Command-line tool

From the top of the repository, this builds fsmanifest as
target/release/fsmanifest:

    cargo build --release -p fsmanifest

The tarballs of a release have it prebuilt, see below.

## C library

From the top of the repository, these build the C library and install
it into /usr, with its man pages:

    src/uapi16/build.sh
    src/uapi16/install.sh --prefix=/usr

`man libuapi16` then describes the library and lists the pages of its
objects and functions.

## Release tarballs

Every release has the C library and fsmanifest prebuilt for x86_64 and
aarch64 Linux with glibc 2.34 or newer, in
uapi16-VERSION-ARCH-linux-gnu.tar.gz. The tarball holds a directory of
that name with what install.sh installs, with bin/fsmanifest and its man
page and completions in share, and with the license texts in
share/licenses/uapi16. These install it into /opt/uapi16:

    mkdir -p /opt/uapi16
    tar --strip-components=1 -C /opt/uapi16 \
        -xf uapi16-0.1.0-x86_64-linux-gnu.tar.gz
    export PKG_CONFIG_PATH=/opt/uapi16/lib/pkgconfig

The tool is /opt/uapi16/bin/fsmanifest then. The directory can be moved
or copied as a whole, but uapi16.pc can't be copied or symlinked out of
it.

SHA256SUMS lists the hashes of the tarballs. SHA256SUMS.asc is its
signature by Christian Brauner <brauner@kernel.org>, with this key and
its signing subkey:

    key     4880 B8C9 BD0E 5106 FC07  0F4F 7B3C 391E FEA9 3624
    subkey  EDBB 6B72 E391 2DBD 5752  1130 8EB0 56D5 3EEC B12D

The SHA256SUMS.asc of 0.1.0 was made with another subkey of the same
key:

    subkey  4087 3457 1EA7 0C78 B332  6928 91C6 1BC0 6578 DCA2

The key is in the [keyring of kernel.org][keyring]. These check a
tarball against the sums and the key:

    sha256sum --ignore-missing -c SHA256SUMS
    gpg --verify SHA256SUMS.asc SHA256SUMS

Each tarball also has an attestation of the GitHub workflow run that
built it, which the GitHub CLI checks:

    gh attestation verify uapi16-0.1.0-x86_64-linux-gnu.tar.gz \
        -R systemd/uapi16 \
        --source-ref refs/tags/v0.1.0 \
        --signer-workflow systemd/uapi16/.github/workflows/release.yml

## Submitting changes

Changes go in as pull requests on GitHub. Every commit carries a
`Signed-off-by:` line from its author. `git commit -s` adds one. With
it the author certifies the Developer Certificate of Origin in the file
DCO. Merge commits don't need one.

HACKING.md has the rules the code follows, how to check a change
against them, and the policy on the use of LLMs and AI tools.

## License

LGPL-2.1-or-later, see LICENSE.

[spec]: https://uapi-group.org/specifications/specs/file_manifest/
[keyring]: https://git.kernel.org/pub/scm/docs/kernel/pgpkeys.git/plain/keys/7B3C391EFEA93624.asc
