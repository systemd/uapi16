# Hacking on uapi16

This file holds the rules the code follows, and how to check a change
against them. The README of src/uapi16 describes the crate and the C
library, and the top of uapi16.h what holds for every function of the C
API. docs/sort.md and docs/scratch-files.md show with moving pictures
how the manifest builder sorts, and where it keeps what does not fit
into memory.

## Checking a change

CI runs all of this on every pull request, and every commit passes it on
its own:

- `cargo build`, `cargo test` and `cargo clippy -- -D warnings`, each
  with and without `--features capi`, on rustc 1.85 and on stable.
- `cargo fmt --check`, and `cargo doc` with `RUSTDOCFLAGS=-D warnings`.
- The same builds and tests for x86_64-unknown-linux-musl and for
  i686-unknown-linux-gnu.
- The tests of the C library: tests/capi.c against the shared and the
  static library, and the programs of examples/, under ASan and UBSan.
- The tests on FAT, of the crate and of the C library.
- uapi16.h compiled on its own as C99 to C23 and as C++11 to C++23,
  with UAPI16_NO_FREEP and without.
- groff renders the man pages of the C library without a warning.
  mandoc renders them as HTML, which the run keeps as the artifact
  man-pages-html.

The C library is tested where it is installed:

    src/uapi16/build.sh
    src/uapi16/install.sh --prefix=$PREFIX
    src/uapi16/tests/capi.sh $PREFIX

The tests on FAT run where UAPI16_TEST_FAT_DIR names a FAT file system
with a file named file, a read-only file named read-only and a
directory named dir. .github/workflows/ci.yml makes one. Its files are
the user's alone, as with fmask=0077: two of the tests have TMPDIR on
it, and a scratch file that gets a name there is refused where others
could open it.

The tests of the C library sign and verify manifests with OpenSSL where
libcrypto.so.3 of OpenSSL 3 is installed, which they load with dlopen(),
and say that they skip that where it is not, which fails CI. Neither the
library nor the build of the tests depends on OpenSSL.

The tests of fsmanifest sign and verify with pkcs7 where libcrypto.so.3
is installed, and with Ed25519, ML-DSA and SLH-DSA keys where it is
OpenSSL 3.5 or later. The job for x86_64 in CI has that, and fails where
any test of fsmanifest says that it skips.

uapi16.h is what cbindgen 0.29.4 writes from capi/ and cbindgen.toml,
and CI checks that. Don't edit it by hand. In src/uapi16:

    cbindgen --config cbindgen.toml --output uapi16.h capi/mod.rs

The man pages of man/ are generated from the comments of uapi16.h, and
regenerated when those change. Don't edit them by hand either. Change
the comments in capi/ and write uapi16.h.

man/html.sh renders the pages as HTML with mandoc, as CI does, with the
page of fsmanifest:

    man/html.sh /tmp/html ../fsmanifest/fsmanifest.1 man/*.3

A change to unsafe code in capi/ also runs its tests that hand out
pointers under Miri:

    cargo +nightly miri test -p uapi16 --features capi --lib capi::tests::own_strings

The same goes for capi::tests::through_pointers,
capi::tests::features_through_pointers,
capi::tests::the_root_of_a_reader, capi::tests::handed_over,
capi::tests::sources_through_pointers,
capi::tests::dos_rules_through_pointers,
capi::tests::partitions_through_pointers,
capi::tests::default_gpt_flags_through_pointers,
capi::tests::error_messages,
capi::tests::readers_of_memory, capi::tests::signed_part_callbacks,
capi::tests::writer_callbacks, capi::tests::writers_through_pointers,
capi::tests::fed_readers, capi::tests::errors_of_fed_readers,
capi::tests::validity_through_pointers,
capi::tests::lent_contents_objects,
capi::tests::threads_read_lent_contents_objects,
capi::tests::lists_after_adds,
capi::tests::lists_after_set,
capi::tests::extensions_through_pointers,
capi::tests::extension_errors_through_pointers,
capi::tests::through_a_pipe, capi::tests::generations,
capi::runs::tests, capi::tests::signature_objects_past_the_most,
capi::tests::unsigned_finishes,
capi::tests::verifier_ops, capi::tests::verifier_callbacks,
capi::tests::seeded_c_gates, capi::tests::writer_verifiers,
capi::tests::checks_what_a_caller_passes and
capi::tests::refused_manifests_in_c.
A change to wipe.rs runs its tests, wipe::tests, under Miri too.

## One behavior

- The Rust API and the C API behave the same. A change to what a call
  does goes into both, in the same series.
- They differ only where the language forces it.
- The writer takes what the reader takes, and refuses what it refuses. A
  writer with a verifier is the one exception: it refuses a signature
  object that its verifier doesn't judge VERIFIED, which every reader
  takes, as its caller asked it to.

## Calls

- A call that can fail returns an int: 0, or a negative errno.
  uapi16_reader_next(), uapi16_reader_next_signature() and
  uapi16_file_object_next_source() return what they read instead.
- What a call is given is checked first, and fails with -EINVAL or
  -EBADF, and after those with -EOPNOTSUPP or -E2BIG, see below. Then
  the process, which fails with -ECHILD. Then the state of the object
  and its fields.
- A call that fails changes nothing and stores nothing, but for one that
  can't be undone: a read or a write that failed, a callback that failed
  and a walk that failed end their object, and
  uapi16_manifest_writer_finish_signed_part() that failed finishes it. A
  finish ends its writer whatever it returns. finish_unsigned() after a
  signature object is the exception: it changes nothing, and its error
  hands the writer back in Rust, as the one of add_tree() does.
- A call that comes again with the same arguments is idempotent, but for
  one that takes an object over.
  uapi16_file_object_add_contents_object() leaves NULL where the
  contents object was, so a second call with the same pointer fails with
  -EINVAL and adds nothing. uapi16_file_object_set_contents() leaves
  NULL in each of its pointers, so a second call with the same pointers
  fails with -EINVAL and changes nothing.
  FileObject::add_contents_object() can come again only with a clone,
  which it adds. The other add calls replace what has the same name, and
  stay idempotent: uapi16_contents_object_add_http_header(),
  uapi16_file_object_add_user_xattr(),
  uapi16_file_object_add_extension(),
  uapi16_contents_object_add_extension(),
  uapi16_signature_object_add_extension(),
  uapi16_manifest_options_add_feature(),
  uapi16_file_object_add_feature() and
  uapi16_manifest_writer_add_object(). uapi16_manifest_writer_add_tree()
  is the other exception: a writer takes one walk, and a second one
  fails with -EINVAL. In Rust it fails with ErrorKind::InvalidArgument,
  and its error hands the writer back. uapi16_reader_set_verifier(),
  uapi16_writer_set_verifier() and uapi16_manifest_writer_set_verifier()
  are exceptions as well: an object takes one verifier, and a second
  call fails with -EINVAL whatever its arguments, as a second walk does.
  So are uapi16_reader_set_signed_part_fn(),
  uapi16_writer_set_signed_part_fn() and
  uapi16_manifest_writer_set_signed_part_fn(), as an object takes one
  callback for its signed part. A call that failed set nothing, so no
  caller needs to repeat one that succeeded.

## Objects

- A call that makes an object returns an int. It stores the new object
  in its `ret_` argument, such as `ret_reader`, where it succeeds, and
  writes nothing there where it fails. One that makes an object of what
  it is given alone is named `_new`, such as uapi16_file_object_new().
  The others are named after how they make it, such as
  uapi16_reader_open(), uapi16_writer_open() and
  uapi16_manifest_writer_create_at().
- Readers and writers have one shape: the call that makes one reads or
  writes nothing, the calls that configure it come next, and then it
  acts. A reader acts with its first read, a writer of records with
  uapi16_writer_begin() or uapi16_writer_begin_signatures(), which write
  what comes first, and a manifest writer with what it is given.
- What takes the signed part is set, never given to the call that makes
  the object: the caller's own callback with the set_signed_part_fn() of
  the object, and a verifier's ops->signed_part with its set_verifier().
  Either comes before the signed part does, as a signer or a caller that
  hashes needs all of it. In Rust, the tee is given at construction, as
  it is a type parameter.
- A free function takes NULL and returns NULL.
- An object is used by one thread at a time. The library takes no locks,
  installs no signal handlers, and runs no thread of its own once a call
  returned.
- In the child of a fork(), every call on an object of the parent that
  can fail fails with -ECHILD. A call that can't fail answers there as
  in the parent, such as uapi16_file_object_has_feature().
- Descriptors, and the bytes of a reader of memory, are borrowed: the
  caller keeps them open, or alive and unchanged, until the object that
  borrows them is freed. The library never closes a descriptor of the
  caller.

## Signatures

- The library makes and verifies no signature, and hashes nothing for
  one. It hands the signed part to the caller, takes the caller's
  verdicts, counts them, and refuses what they don't allow.
- A verdict that counts is said on purpose: UAPI16_VERDICT_VERIFIED in
  C, whose number is none of 0, 1 and true, and Verdict::Verified with a
  SignatureVerified from SignatureVerified::assertion() in Rust. A
  return value of 0 or more never means verified, and a callback's error
  is apart from its verdict.
- One gate, in verify.rs, counts the verdicts of Rust and of C.
- Who verifies, and how verdicts count, is set by the caller before a
  reader's first read. Nothing in a manifest selects or relaxes it.
- A verifier is one unit, set once: in C a uapi16_verifier_ops_t with
  its mechanisms and its userdata, in Rust an object that is Write and
  SignatureVerifier. A reader's verifier always gets the signed part.
- Nothing passes without a verdict: a verifier without verify, or of no
  mechanism, is refused, and a reader without a verifier verifies
  nothing, and its end says nothing about signatures.
- Every error a reader makes itself ends it, as an error of its input
  does: the cap, the gate, a verifier. None is -EAGAIN.
- The Rust reader hands out the root and the file objects as Unverified,
  and only a reader makes the ManifestVerified that takes them out. Only
  the C layer, whose objects carry no type and whose proof is
  UAPI16_READ_END, and the tests take an object out without one, with
  into_value().
- A reader and a writer take the same number of signature objects.
- A writer that handed its signed part to a signer finishes only with a
  signature object, or with finish_unsigned(). A signature object it
  refused doesn't count.

## Getters and setters

- A getter returns an int, and stores what it gets in its last
  argument. A field the object doesn't have fails with -ENODATA and
  stores nothing. A few getters store the value of an object without the
  field instead: uapi16_file_object_inode_flags(), dos_attributes() and
  gpt_named_flags() store 0 in both `stated` and `set`,
  valid_since_usec() stores 0, validity() UAPI16_VALIDITY_GOOD and
  complete() UAPI16_COMPLETE_YES, uapi16_contents_object_offset()
  stores 0, and the counts
  uapi16_file_object_contents(), uapi16_contents_object_http_headers(),
  uapi16_file_object_extensions(), uapi16_contents_object_extensions()
  and uapi16_signature_object_extensions() store 0. A string of an error
  is another exception: its getter can't fail and returns it, or NULL
  where the error has none, as uapi16_error_path() and
  uapi16_error_message() do. The features are another one: they are
  asked for one at a time, and uapi16_file_object_has_feature(),
  uapi16_file_object_has_stated_feature() and
  uapi16_manifest_report_feature_dropped() can't fail and return a bool,
  false for a feature this library doesn't have, for UAPI16_FEATURE_NONE
  and for NULL. has_feature() answers for the default features where the
  root lists none. uapi16_file_object_is_dos_read_only() is the last
  one: it says what readOnly and the mode make of the read-only attribute
  of DOS, as the specification has it, and it can't fail and returns a
  bool as well, false for NULL.
- Strings and bytes that come out belong to the object. They live until
  their field is set again or the object is freed. So does a contents
  object that uapi16_file_object_contents_object() lends, which lives
  until the contents objects change, the type is set or a reader fills
  the object again, as Rust's FileObject::contents() borrows them.
- Bytes come as a pointer and a size. Bytes that are there and empty are
  a pointer that is not NULL, with the size 0. A list comes the same way,
  as a pointer to its first element and how many there are, such as the
  extended attributes of uapi16_file_object_set_user_xattrs().
- Values that belong together come as one fixed struct, such as
  uapi16_flags_t. A struct that can grow is one that only the library
  fills, or one that only the library reads. It takes its size as an
  argument of the call, as uapi16_source_t and uapi16_verifier_ops_t do.
  The call fills the first as copy_struct_to_user() does, so a caller
  needs no initializer, and reads the second as copy_struct_from_user()
  does: a smaller struct has the fields it lacks NULL or 0, and a larger
  one with a field set that this library doesn't know fails with -E2BIG.
  Such a struct grows only at its end, by fields that NULL or 0 leaves
  unused.
- Features go in one at a time, or as a list of uapi16_feature_t as
  uapi16_manifest_options_set_features() takes it, and come out one at a
  time, as a bool, as uapi16_file_object_has_feature() gives them. C has
  no type for a set of them.
- A struct that the library fills or reads ends at its last field on
  every ABI, with no padding after it. Its pointers and sizes have their
  natural types, as in the options of libbpf and not as the u64 of the
  kernel's structs: the caller and the library always share an ABI. It
  has no bools: a flag is a bit of a u64, and a state the number of an
  enum. tests/layout.h and capi/types.rs pin its size and every offset
  on x86-64 and on i386, so a change of the layout fails CI.
- A setter stores what it is given and checks the call alone. A writer
  checks the whole object. So a setter of a field that only the root has,
  such as uapi16_file_object_set_fs_label() or
  uapi16_file_object_set_order(), stores it on any object, and a writer
  refuses it on any other.
- A setter of a field fails with -EINVAL for an argument it can't take,
  and with -ECHILD in a child after fork(), and in no other way. The
  calls that configure a reader or a writer, such as
  uapi16_reader_set_verifier() and uapi16_reader_set_max_signatures(),
  store no error either and fail as such a setter does, with -E2BIG for
  a struct of a later header besides, and also for the state of their
  object, after the checks of what they are given and of their process,
  as "Calls" has them: a reader with -EINVAL once it read, a writer with
  -ESTALE once it takes nothing more and with -EINVAL once it wrote a
  signature object for how many it writes, and either with -EINVAL for a
  second verifier or a second callback of the signed part.
- A value that a later header can name and this library doesn't know is
  the exception: a feature, an order, a value of `complete`, a state of
  validity, a flag or a bit of flags of a later library fails with
  -EOPNOTSUPP instead, so that a program built against a later header
  can tell a library that is too old from a call that is wrong. That
  goes for the setters, for the flags of
  uapi16_manifest_writer_add_tree() and for those of
  uapi16_file_object_next_source() alike. -EINVAL stays for a value that
  is never valid: UAPI16_FEATURE_NONE and a number above INT_MAX as a
  feature, a bit past its field, such as an inode flag from bit 32 on, a
  bit that is none of the field, such as the DOS bits 0x08 and 0x10 for
  the kind of a directory entry, and a bit whose field has a setter of
  its own, such as UAPI16_GPT_FLAG_READ_ONLY in
  uapi16_file_object_set_gpt_named_flags(). A call that has both fails
  with -EINVAL. A call that turns a feature off takes one that this
  library doesn't have, which is off anyway, and so does
  uapi16_file_object_retain_features(), as an object has no fields of
  it. A struct of a later header that sets a field this library doesn't
  know fails with -E2BIG, as copy_struct_from_user() does, for the same
  reason.
- Every setter takes its field away, with NULL or with the NONE or
  UNSTATED value of its type, such as UAPI16_SIZE_NONE, or, where the
  getter stores a value for an object without the field, with that
  value. Bytes and lists that are NULL are none, whatever their size.
  What every object has is the exception: the name and the type of a
  file object, the mechanism of a signature object, and the features of
  options and of the root. NULL fails with -EINVAL for a name and a
  mechanism, a type has no NONE, and options and a root that are given
  NULL or a count of 0 as features record none. On the root the default
  features take the list away.
- A NONE value is never the value of a field: a reader refuses a
  manifest that has it, and a writer an object that has it, with
  fieldRange, as for the user ID 4294967295. So whatever a getter stores
  goes back to its setter as it is. inodeToken 0, which the specification
  has for a file with one name, reads as no token.
- Strings that go in are NUL-terminated UTF-8, read during the call. The
  object keeps a copy, so a setter can be given a string of its own
  object.

## Types and names

- Masks are 64 bits wide. So are enums, which only grow, so a switch
  over one needs a default case.
- What a call stores into is named `ret_<what>`, such as `ret_size`.
  No parameter has a single letter for a name.
- A C function is named `uapi16_<object>_<call>` after its Rust
  counterpart, where it has one: uapi16_file_object_name() is
  FileObject::name().

## Compatibility

- Before 1.0, a release can change the Rust API and the C API, and take
  functions away.
- A C function that is new, or that changes how it is called, goes to
  the node of the next release in libuapi16.sym. A program built against
  an earlier release then fails to find it instead of calling it the
  old way. From 1.0 on, a released node never changes.
- uapi16.h compiles on its own, in C and in C++, with `-Wall -Wextra
  -Werror`.

## Unsafe code

- The crate denies unsafe code. The exceptions are the casts in name.rs,
  the modules ioctl, nss and wipe, and the module capi.
- fsmanifest denies unsafe code as well. The exceptions are its module
  libcrypto, which loads libcrypto of OpenSSL with dlopen() and calls
  it, and its module signals, which catches signals with sigaction()
  while a passphrase is asked for, and raises SIGPIPE where a reader went
  away. No pointer of libcrypto leaves its module.
- Every unsafe block has a `// SAFETY:` comment that says why it holds.
  Every unsafe function has a `# Safety` section that says what its
  caller promises.
- A function of capi copies the strings and the bytes it is given
  before it borrows an object to change it, and the methods take the
  copies, see capi/mod.rs. Only Miri's own_strings catches a call that
  does it the other way round.

## Using LLMs and AI tools

uapi16 follows the [policy of systemd on the use of LLMs and AI
tooling][llm]. You may use generative AI and LLM tools ("AI") to help
create contributions, as long as you review and edit what they produce
so it follows the rules of this file.

1. **You are the author.** You must be able to explain every part of
   your contribution and why it was done that way, and you own the code
   like any other code you wrote. Do not list AI tools as author or
   co-author, or credit them in any way that suggests ownership.

2. **You must understand what you contribute.** Do not submit
   AI-generated code that you do not understand. If you cannot explain
   the code you contributed, your contribution will not be merged and
   any further pull requests will likely not get reviewed.

3. **You must speak for yourself.** Do not let an AI agent open pull
   requests or post for you. Write issues and review comments yourself.

   You may use AI to help write commit messages, code comments, and pull
   request descriptions, but you must review and edit the result so it
   matches the style of existing commits and pull requests. A pull
   request description briefly explains what the change does and why.
   Avoid the "AI voice": unusual metaphors, filler, headings and bullet
   lists for a simple change, file-by-file summaries that restate the
   diff, and excessive detail about unimportant things.

   The first time maintainers find that you let AI communicate for you,
   or that you posted AI-written text without reviewing it, you get a
   warning. The second time, you are banned from the project.

4. **You are responsible for licensing.** Make sure your contribution,
   including any AI-generated code, is compatible with the license of
   the project, LGPL-2.1-or-later, see LICENSE.

## Submitting changes

See the README.

[llm]: https://github.com/systemd/systemd/blob/main/docs/CONTRIBUTING.md#policy-on-the-use-of-large-language-models-llms-and-ai-tooling
