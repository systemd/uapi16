// SPDX-License-Identifier: LGPL-2.1-or-later
//! uapi16_reader, the reader of a manifest, and its functions.

use super::*;

/// Summary: read a manifest record by record
///
/// A uapi16_reader reads a manifest record by record. It checks each record
/// against the rules of the specification, including that the file objects
/// below a directory follow it directly, in the order that the manifest
/// declares.
///
/// uapi16_reader_open(), uapi16_reader_open_memory() and
/// uapi16_reader_new() create a reader, and uapi16_reader_free() frees it.
/// uapi16_reader_set_signed_part_fn(), uapi16_reader_set_verifier(),
/// uapi16_reader_set_verify_flags() and uapi16_reader_set_max_signatures()
/// configure it, and must be called before the first read.
///
/// uapi16_reader_next() returns UAPI16_READ_ROOT once it has read the root,
/// then UAPI16_READ_FILE for each file object, and UAPI16_READ_END once it
/// has read and checked the trailer. If signature objects follow the file
/// objects, it returns UAPI16_READ_SIGNATURES_BEGIN before them. The caller
/// can then read them with uapi16_reader_next_signature(), or call
/// uapi16_reader_next() again, which reads and checks them without
/// returning them.
///
/// The library does not verify signatures itself. Until a read returns
/// UAPI16_READ_END, the manifest may be truncated. A caller that needs a
/// signed manifest must set a verifier with uapi16_reader_set_verifier().
/// With a verifier, UAPI16_READ_END means that the manifest is not
/// truncated and that the verifier accepted it. Without one, it means only
/// that the manifest is not truncated, and a manifest that ends without
/// UAPI16_READ_SIGNATURES_BEGIN has no signature objects. A manifest that
/// the verifier accepted need not be current: an older manifest signed
/// with the same key is accepted as well. What makes a manifest expire is
/// the validity window of its root, which
/// uapi16_file_object_check_validity() checks.
///
/// As the reader reads the signed part of the manifest, the bytes that its
/// signatures cover, it passes them to the callback of
/// uapi16_reader_set_signed_part_fn() and to the verifier.
///
/// A read that fails ends the reader. Every later call to
/// uapi16_reader_next(), uapi16_reader_next_signature() and
/// uapi16_reader_feed() then fails with ESTALE. A failure with -EAGAIN does
/// not end the reader.
///
/// Return value: On failure, the functions that take `reterr_error` also
/// store an error in `*reterr_error`, unless `reterr_error` is NULL. Its
/// kind is the one given in parentheses after the errno below. The caller
/// frees it with uapi16_error_free().
///
/// Errors:
///
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `reader` is NULL, or one of
///   the `ret_` arguments is NULL.
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `reterr_error` points to a
///   pointer that is not NULL, such as an error that was not freed. In that
///   case, the function stores no error.
/// - ECHILD (UAPI16_ERROR_INVALID_ARGUMENT): The function was called in the
///   child of a fork(2) with an object that the parent created.
/// - UAPI16_ERROR_IO: uapi16_reader_next() and
///   uapi16_reader_next_signature() can also fail with any error of read(2).
///   The kind of such an error is UAPI16_ERROR_IO.
/// - UAPI16_ERROR_CALLBACK: If a callback of the reader or of its verifier
///   fails, uapi16_reader_next() and uapi16_reader_next_signature() fail
///   with the errno that the callback returned. The kind of such an error is
///   UAPI16_ERROR_CALLBACK. See uapi16_signed_part_fn_t(3) and
///   uapi16_verify_fn_t(3).
///
/// Notes:
///
/// A reader keeps at most one record and a buffer of 64 KiB in memory,
/// whatever the size of the manifest. It reads its input once, from start
/// to end, so the input can be a pipe.
///
/// The reader does not compare the file objects that share an inode token,
/// see uapi16_file_object_inode_token(). A caller that turns the file
/// objects with the same token into hard links of one file must compare
/// each of them with the first file object that has the token, and refuse
/// one that differs in type, mode, owner, size or hash. Otherwise a later
/// name gets the first one's file, whatever its own file object states.
///
/// Examples:
///
/// The following program prints the number of regular files that a
/// manifest lists, and the sum of the sizes that the manifest records for
/// them. It sets no verifier, so it reads any valid manifest, signed or
/// not.
///
/// ```c
/// #include <fcntl.h>
/// #include <inttypes.h>
/// #include <stdio.h>
/// #include <stdlib.h>
/// #include <string.h>
/// #include <sys/stat.h>
/// #include <unistd.h>
/// #include <uapi16.h>
///
/// int
/// main(int argc, char *argv[])
/// {
///     int fd, r;
///     uint32_t type;
///     uint64_t size, files = 0, bytes = 0;
///     uapi16_error *error = NULL;
///     uapi16_reader *reader = NULL;
///     uapi16_file_object *object = NULL;
///
///     if (argc != 2) {
///         fprintf(stderr, "Usage: %s MANIFEST\n", argv[0]);
///         exit(EXIT_FAILURE);
///     }
///
///     fd = open(argv[1], O_RDONLY | O_CLOEXEC);
///     if (fd == -1) {
///         perror("open");
///         exit(EXIT_FAILURE);
///     }
///
///     r = uapi16_reader_open(fd, &reader, &error);
///     while (r >= 0) {
///         r = uapi16_reader_next(reader, &object, &error);
///         if (r == UAPI16_READ_END)
///             break;
///         if (r != UAPI16_READ_FILE)
///             continue;
///         if (uapi16_file_object_type(object, &type) < 0
///             || !S_ISREG(type))
///             continue;
///         files++;
///         if (uapi16_file_object_size(object, &size) == 0)
///             bytes += size;
///     }
///     if (r < 0) {
///         const char *message = strerror(-r);
///
///         if (error != NULL)
///             message = uapi16_error_message(error);
///         fprintf(stderr, "%s: %s\n", argv[1], message);
///         exit(EXIT_FAILURE);
///     }
///
///     printf("%" PRIu64 " regular files, %" PRIu64 " bytes\n",
///            files, bytes);
///
///     uapi16_file_object_free(object);
///     uapi16_reader_free(reader);
///     close(fd);
///     exit(EXIT_SUCCESS);
/// }
/// ```
///
/// See also: fsmanifest(1)
#[derive(Debug)]
pub(super) struct uapi16_reader {
    /// The reader, of what the reader was opened on, with the callback of
    /// the caller and that of its verifier as its tee.
    pub(super) reader: Reader<Input, SignedPartFns>,
    /// The root of the manifest as the file object that
    /// uapi16_reader_root() hands out, once uapi16_reader_next() read it,
    /// which `has_root` says. It is a field of its own, so that the pointer
    /// to it comes from the reader as it is, see uapi16_reader_root().
    pub(super) root: uapi16_file_object,
    pub(super) has_root: bool,
    stage: Stage,
    /// ops->verify of the verifier, with the `userdata` of the call that
    /// set it, see uapi16_reader_set_verifier().
    verify: Option<VerifyFn>,
    pub(super) process: Process,
}

/// What a reader of the C API reads its manifest from.
#[derive(Debug)]
pub(super) enum Input {
    /// The descriptor that the caller lent to uapi16_reader_open().
    Lent(Lent<File>),
    /// The bytes that the caller lent to uapi16_reader_open_memory().
    Memory(LentBytes),
    /// The bytes the caller feeds a reader of uapi16_reader_new() with,
    /// which go to the decoder past the input.
    Fed(Fed),
}

impl Read for Input {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Input::Lent(file) => file.read(buf),
            Input::Memory(bytes) => bytes.read(buf),
            Input::Fed(fed) => fed.read(buf),
        }
    }
}

/// How far a reader of the C API has got in its manifest.
#[derive(Debug)]
enum Stage {
    /// The root comes.
    Root,
    /// File objects come.
    Files,
    /// The file objects are done and signature objects come. The first of
    /// them was read to find that out, and waits here until a caller takes
    /// it or passes over it, which is when the verifier judges it: the
    /// call that consumes it runs the callback, as for every other one.
    Signatures(Option<SignatureObject>),
    /// The trailer was read, so the manifest is not truncated.
    End,
    /// A call failed to read an object. The reader takes nothing more.
    Failed,
}

impl Object for uapi16_reader {}

impl uapi16_reader {
    /// What uapi16_reader_open() does. The reader has `fd` on loan, and
    /// reads the manifest from it.
    ///
    /// # Safety
    ///
    /// `fd` stays open until the reader this returns is dropped.
    pub(super) unsafe fn open(fd: Descriptor<'_>) -> Result<uapi16_reader, uapi16_error> {
        // SAFETY: the reader keeps the `Lent` until it is dropped, and the
        // descriptor stays open for that long, as the caller says.
        let file = unsafe { fd.lend::<File>() }?;
        Ok(uapi16_reader::from_input(Input::Lent(file)))
    }

    /// What uapi16_reader_open_memory() does. The reader reads `bytes` as
    /// it reads a file, through its buffer a piece at a time, and never
    /// keeps a copy of all of them. The callbacks of the signed part get it
    /// from that buffer.
    ///
    /// # Safety
    ///
    /// The bytes stay where they are and as they are until the reader this
    /// returns is dropped.
    unsafe fn open_memory(bytes: &[u8]) -> uapi16_reader {
        // SAFETY: the reader keeps them until it is dropped, and they stay
        // where they are and as they are for that long, as the caller says.
        uapi16_reader::from_input(Input::Memory(unsafe { LentBytes::new(bytes) }))
    }

    /// What uapi16_reader_new() does: a reader that its caller feeds.
    pub(super) fn new() -> uapi16_reader {
        uapi16_reader::from_input(Input::Fed(Fed::default()))
    }

    /// What uapi16_reader_set_signed_part_fn() does, with the callback
    /// `callback`. The checks come in the order of the header: what the
    /// call is given, the process, and then the reader.
    pub(super) fn set_signed_part_fn(&mut self, callback: SignedPartFn) -> Result<(), uapi16_error> {
        if callback.is_none() {
            return Err(uapi16_error::misuse());
        }
        self.process.check()?;
        self.reader.check_configurable()?;
        if !self.reader.tee_mut().own.is_none() {
            let message = "the reader has a callback for the signed part, and takes one";
            return Err(Error::new(ErrorKind::InvalidArgument, message.to_string()).into());
        }
        self.reader.tee_mut().own = callback;
        Ok(())
    }

    /// What uapi16_reader_feed() does: the number of the bytes it took.
    fn feed(&mut self, bytes: &[u8]) -> Result<usize, uapi16_error> {
        self.process.check()?;
        let fed = match self.reader.get_ref() {
            Input::Fed(fed) => fed,
            Input::Lent(_) | Input::Memory(_) => return Err(uapi16_error::misuse()),
        };
        if fed.has_ended() {
            return Err(uapi16_error::misuse());
        }
        if matches!(self.stage, Stage::Failed) {
            return Err(self.ended());
        }
        Ok(self.reader.feed_input(bytes))
    }

    /// What uapi16_reader_set_max_signatures() does.
    pub(super) fn set_max_signatures(&mut self, max: u64) -> Result<(), uapi16_error> {
        self.process.check()?;
        Ok(self.reader.set_max_signatures(max)?)
    }

    /// What uapi16_reader_feed_end() does.
    fn feed_end(&mut self) -> Result<(), uapi16_error> {
        self.process.check()?;
        match self.reader.get_mut() {
            Input::Fed(fed) => fed.end(),
            Input::Lent(_) | Input::Memory(_) => return Err(uapi16_error::misuse()),
        }
        Ok(())
    }

    /// The reader of the manifest that `input` has. It reads nothing yet,
    /// and has no callback for the signed part yet.
    fn from_input(input: Input) -> uapi16_reader {
        // The verifier of the reader gets every piece as well, after the
        // callback of the caller, once it has one.
        let tee = SignedPartFns {
            own: SignedPartFn::none(),
            verifier: SignedPartFn::none(),
        };
        // A fed reader has what it reads fed to it, and needs no buffer.
        let reader = match input {
            Input::Fed(_) => Reader::unbuffered(input, tee),
            Input::Lent(_) | Input::Memory(_) => Reader::open_with_tee(input, tee),
        };
        uapi16_reader {
            reader,
            root: uapi16_file_object::from(&RootObject::default()),
            has_root: false,
            stage: Stage::Root,
            verify: None,
            process: Process::current(),
        }
    }

    /// What uapi16_reader_set_verifier() does, with the copies of what it
    /// is given: the mechanisms `mechanisms`, and the callbacks
    /// `signed_part` and `verify` of its ops, which take their `userdata`,
    /// of a struct that sets a field this library doesn't know where
    /// `later` says so. The checks come in the order of the header: what
    /// the call is given, -E2BIG, the process, and then the reader.
    pub(super) fn set_verifier(
        &mut self,
        mechanisms: Vec<String>,
        signed_part: SignedPartFn,
        verify: VerifyFn,
        later: bool,
    ) -> Result<(), uapi16_error> {
        let mechanisms = Gate::checked_mechanisms(mechanisms)?;
        // A reader's verifier gets the signed part, and judges.
        if signed_part.is_none() || verify.is_none() {
            return Err(uapi16_error::misuse());
        }
        if later {
            return Err(uapi16_error::later_struct());
        }
        self.process.check()?;
        self.reader.set_c_verifier(mechanisms)?;
        self.reader.tee_mut().verifier = signed_part;
        self.verify = Some(verify);
        Ok(())
    }

    /// What uapi16_reader_set_verify_flags() does.
    pub(super) fn set_verify_flags(&mut self, flags: uapi16_verify_flags_t) -> Result<(), uapi16_error> {
        let flags = VerifyFlags::from_bits(flags)?;
        self.process.check()?;
        Ok(self.reader.set_verify_flags(flags)?)
    }

    /// Consumes the signature object `signature`, which the reader read: as
    /// the object of the C API that the call hands out or passes over, and
    /// which the verifier judged before, where the verdict on it can still
    /// change the end. The verifier gets the object itself, which moves on
    /// afterwards without a copy. One that fails, or gives a verdict this
    /// library doesn't have, ends the reader, and its error is about the
    /// record of the object.
    fn consumed(&mut self, signature: SignatureObject) -> Result<uapi16_signature_object, Unread> {
        let object = uapi16_signature_object::from(signature);
        let Some(verify) = &self.verify else {
            return Ok(object);
        };
        let Some(at) = self.reader.wanted(&object.signature) else {
            return Ok(object);
        };
        match verify.judge(&object) {
            Ok(Some(verdict)) => self.reader.count_verdict(at, &verdict),
            Ok(None) => {}
            Err(e) => {
                let e = e.in_record(self.reader.record_number());
                self.stage = Stage::Failed;
                return Err(Unread::Failed(self.reader.fail(e).into()));
            }
        }
        Ok(object)
    }

    /// The error of a call on a reader whose read failed: the one of the
    /// reader of the crate, which says what the read failed with, about its
    /// record and its file.
    fn ended(&self) -> uapi16_error {
        match self.reader.check_ended() {
            Err(e) => e.into(),
            // A reader is failed only once the reader of the crate is.
            Ok(()) => uapi16_error::ended(),
        }
    }

    /// Reads the next object of the manifest, or None once its trailer was
    /// read. An error ends the reader where it ended the reader of the
    /// crate, which says so. The one that does not is that of a descriptor
    /// that does not block and has nothing right now: the reader lost
    /// nothing then, and reads on with the next call.
    fn pull(&mut self) -> Result<Option<ReadObject>, Unread> {
        match self.reader.next() {
            Some(Ok(object)) => Ok(Some(object)),
            None => {
                self.stage = Stage::End;
                Ok(None)
            }
            Some(Err(_)) if !self.reader.has_failed() => Err(Unread::Again),
            Some(Err(e)) => {
                self.stage = Stage::Failed;
                Err(Unread::Failed(e.into()))
            }
        }
    }

    /// What uapi16_reader_next() does: what the call returns. A file
    /// object goes to `kept`, which stays as it is where the call returns
    /// anything but UAPI16_READ_FILE: the root as well, which
    /// uapi16_reader_root() hands out. An object of the caller that the
    /// call is to fill is one of this process, as every object a call is
    /// given.
    pub(super) fn next(&mut self, kept: Refill<'_, uapi16_file_object>) -> Result<uapi16_read_t, Unread> {
        self.process.check()?;
        kept.object().map_or(Ok(()), |object| object.process.check())?;
        loop {
            match self.stage {
                Stage::Failed => return Err(self.ended().into()),
                Stage::End => return Ok(uapi16_read_t::UAPI16_READ_END),
                Stage::Root => match self.pull()? {
                    // C objects carry no type: what the reader hands out
                    // counts once it returned UAPI16_READ_END.
                    Some(ReadObject::Root(root)) => {
                        self.root = uapi16_file_object::from(&**root.unverified());
                        self.has_root = true;
                        self.stage = Stage::Files;
                        return Ok(uapi16_read_t::UAPI16_READ_ROOT);
                    }
                    other => unreachable!("a reader returns the root first, not {:?}", other),
                },
                Stage::Files => match self.pull()? {
                    Some(ReadObject::File(object)) => {
                        kept.store(uapi16_file_object::from(*object.into_value()));
                        return Ok(uapi16_read_t::UAPI16_READ_FILE);
                    }
                    Some(ReadObject::Signature(signature)) => {
                        self.stage = Stage::Signatures(Some(signature));
                        return Ok(uapi16_read_t::UAPI16_READ_SIGNATURES_BEGIN);
                    }
                    Some(other) => unreachable!("a reader returns the root once, not {:?}", other),
                    None => {}
                },
                // The signature objects are passed over. The reader checks
                // each of them all the same, and that no file object comes
                // after them, and the verifier judges them.
                Stage::Signatures(ref mut waiting) => {
                    let signature = match waiting.take() {
                        Some(signature) => Some(signature),
                        None => match self.pull()? {
                            Some(ReadObject::Signature(signature)) => Some(signature),
                            // The reader refuses a file object after a
                            // signature object, and returns the root once,
                            // so neither comes here.
                            Some(_) | None => None,
                        },
                    };
                    if let Some(signature) = signature {
                        self.consumed(signature)?;
                    }
                }
            }
        }
    }

    /// What uapi16_reader_next_signature() does: what the call returns. A
    /// signature object goes to `kept`, as a file object of
    /// uapi16_reader_next() does. It is not a valid call while file objects
    /// come. At the end of a manifest it says so, also for a manifest that
    /// has no signature objects.
    pub(super) fn next_signature(
        &mut self,
        kept: Refill<'_, uapi16_signature_object>,
    ) -> Result<uapi16_read_t, Unread> {
        self.process.check()?;
        kept.object().map_or(Ok(()), |signature| signature.process.check())?;
        loop {
            let signature = match &mut self.stage {
                Stage::Failed => return Err(self.ended().into()),
                Stage::End => return Ok(uapi16_read_t::UAPI16_READ_END),
                Stage::Root | Stage::Files => return Err(uapi16_error::misuse().into()),
                Stage::Signatures(waiting) => waiting.take(),
            };
            let signature = match signature {
                Some(signature) => Some(signature),
                None => match self.pull()? {
                    Some(ReadObject::Signature(signature)) => Some(signature),
                    // The reader refuses a file object after a signature
                    // object, and returns the root once, so neither comes
                    // here.
                    Some(_) | None => None,
                },
            };
            if let Some(signature) = signature {
                kept.store(self.consumed(signature)?);
                return Ok(uapi16_read_t::UAPI16_READ_SIGNATURE);
            }
        }
    }
}

/// Why a read of a reader of the C API returned no object.
#[derive(Debug)]
pub(super) enum Unread {
    /// The input has nothing right now, a descriptor that does not block.
    /// The reader lost nothing, and reads on with the next call. That is
    /// -EAGAIN, without an error object: an event loop gets it once a
    /// record, so a loop that passes the same error pointer every time
    /// works, without one to free each time.
    Again,
    /// What went wrong.
    Failed(uapi16_error),
}

impl From<uapi16_error> for Unread {
    fn from(error: uapi16_error) -> Unread {
        Unread::Failed(error)
    }
}

/// uapi16_reader_open() creates a reader for the manifest that the file
/// descriptor `fd` refers to, and stores it in `*ret_reader`. It does not
/// read from `fd`. The first call to uapi16_reader_next() reads the root,
/// and fails if the manifest is malformed or empty.
///
/// The reader uses `fd` until uapi16_reader_free() returns, and never
/// closes it. The caller must keep `fd` open until then.
///
/// `fd` may be nonblocking, such as a pipe that an event loop polls.
/// uapi16_reader_next() then returns -EAGAIN when `fd` has no data ready.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EBADF (UAPI16_ERROR_INVALID_ARGUMENT): `fd` is negative.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_reader_open(
    fd: c_int,
    ret_reader: *mut *mut uapi16_reader,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorOut::new(reterr_error) };
    // SAFETY: by the rules of the caller `fd` is one of its descriptors
    // unless it is negative.
    let fd = unsafe { Descriptor::new(fd) };
    let made = if !ret_reader.is_null() && reterr_error.is_clear() {
        // SAFETY: by the rules of the caller `fd` stays open until the
        // reader is freed, which is when it is dropped.
        unsafe { uapi16_reader::open(fd) }
    } else {
        Err(uapi16_error::misuse())
    };
    // SAFETY: by the rules of the caller `ret_reader` is NULL or valid for the
    // write of a pointer.
    unsafe { uapi16_reader::returned(made, ret_reader, reterr_error) }
}

/// uapi16_reader_open_memory() creates a reader for the manifest in the
/// `size` bytes at `data`, and stores it in `*ret_reader`. Like
/// uapi16_reader_open(), it does not read the manifest yet.
///
/// The reader uses the buffer until uapi16_reader_free() returns, and the
/// caller must not change or free it until then. Nothing that the reader
/// returns points into the buffer, so the objects and errors that it
/// returned stay valid after the buffer is freed. The end of the buffer is
/// the end of the input, so uapi16_reader_next() never returns -EAGAIN for
/// such a reader.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `data` is NULL and `size` is
///   not 0, or `size` is larger than PTRDIFF_MAX.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_reader_open_memory(
    data: *const c_void,
    size: usize,
    ret_reader: *mut *mut uapi16_reader,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorOut::new(reterr_error) };
    // SAFETY: by the rules of the caller `data` is NULL or valid for the read
    // of `size` bytes, which do not change until the reader that the call
    // makes is freed, or until the call returns where it makes none.
    let bytes = unsafe { Bytes::new(data, size) };
    let made = if !ret_reader.is_null() && reterr_error.is_clear() {
        // SAFETY: the reader borrows the bytes, which nothing frees or
        // changes until it is freed, as the caller says, and the call
        // frees nothing.
        let bytes = unsafe { bytes.borrow() };
        bytes.map(|bytes| {
            // SAFETY: the bytes stay where they are and as they are until
            // the reader is freed, which is when it is dropped, as the
            // caller says.
            unsafe { uapi16_reader::open_memory(bytes) }
        })
    } else {
        Err(uapi16_error::misuse())
    };
    // SAFETY: by the rules of the caller `ret_reader` is NULL or valid for the
    // write of a pointer.
    unsafe { uapi16_reader::returned(made, ret_reader, reterr_error) }
}

/// uapi16_reader_new() creates a reader that the caller feeds with
/// uapi16_reader_feed(), and stores it in `*ret_reader`. The caller marks
/// the end of the input with uapi16_reader_feed_end(). This is for a
/// manifest that arrives in pieces, such as in the callbacks of a download.
///
/// uapi16_reader_next() returns -EAGAIN when the reader needs more input.
/// It returns UAPI16_READ_END only after uapi16_reader_feed_end(), since
/// nothing may follow the trailer.
///
/// Return value: 0 on success, or a negative errno value on failure.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_reader_new(ret_reader: *mut *mut uapi16_reader) -> c_int {
    let made = if ret_reader.is_null() {
        Err(uapi16_error::misuse())
    } else {
        Ok(uapi16_reader::new())
    };
    // SAFETY: by the rules of the caller `ret_reader` is NULL or valid for the
    // write of a pointer.
    unsafe { uapi16_reader::returned(made, ret_reader, ErrorOut::NONE) }
}

/// uapi16_reader_set_signed_part_fn() sets `fn` as the callback that
/// receives the signed part of the manifest as the reader reads it, with
/// `userdata` as its last argument.
///
/// The signed part is what the signature objects sign: the bytes of the
/// manifest before the record separator of the first signature object, or
/// before the record separator of the trailer in a manifest without
/// signature objects. These are the raw bytes of the manifest, with its
/// record separators, whitespace and the objects of other media types,
/// which the reader otherwise skips. A signer signs exactly these bytes.
///
/// The reader passes the bytes to `fn` in order, each byte once, in
/// nonempty pieces of at most UAPI16_RECORD_SIZE_MAX bytes. It passes the
/// bytes of a record once it has read the record, and passes nothing after
/// the signed part. A piece is in a buffer of the reader, and is valid only
/// during the call to `fn`. `fn` has received the whole signed part by the
/// time uapi16_reader_next() returns UAPI16_READ_SIGNATURES_BEGIN or
/// UAPI16_READ_END.
///
/// `fn` runs inside uapi16_reader_next(), on the calling thread, and in no
/// other function. It returns and fails as uapi16_signed_part_fn_t(3)
/// describes. If it fails, the reader ends, and uapi16_reader_next() fails
/// with an error of the kind UAPI16_ERROR_CALLBACK. `userdata` must stay
/// valid until the reader is freed or a read fails. `fn` must not use the
/// reader, its root, or the object in `*ret_object` of the running call.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `fn` is NULL.
/// - EINVAL: The reader already has a callback.
/// - EINVAL: The reader has started reading, see uapi16_reader_next().
///
/// Notes: A tool that derives an identifier from a manifest, such as a file
/// system UUID, should derive it from the signed part, which does not
/// change when the manifest is signed.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_reader_set_signed_part_fn(
    reader: *mut uapi16_reader,
    r#fn: uapi16_signed_part_fn_t,
    userdata: *mut c_void,
) -> c_int {
    // SAFETY: by the rules of the caller `fn` is NULL or a callback as
    // uapi16_signed_part_fn_t says, which takes `userdata` until the reader
    // is freed or ended, and a reader that ended calls it no more.
    let callback = unsafe { SignedPartFn::new(r#fn, userdata) };
    // SAFETY: by the rules of the caller `reader` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_reader::change(reader, |reader| reader.set_signed_part_fn(callback)) }
}

/// uapi16_reader_feed() passes the `size` bytes at `data` to a reader
/// created with uapi16_reader_new(), and stores in `*ret_taken` how many of
/// them the reader took. The reader takes bytes up to the end of the record
/// that it is reading, and holds at most one record. Once it has taken the
/// end of a record, it takes no more bytes until uapi16_reader_next() or
/// uapi16_reader_next_signature() has returned -EAGAIN. So a caller feeds
/// bytes, reads until a read returns -EAGAIN, and then feeds the bytes that
/// the reader did not take.
///
/// The reader copies the bytes that it takes. uapi16_reader_feed() reads no
/// record and runs no callback, so it does not fail for a malformed
/// manifest. The next read fails instead.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): `data` is NULL and `size` is
///   not 0, or `size` is larger than PTRDIFF_MAX.
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): The reader was not created
///   with uapi16_reader_new().
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): uapi16_reader_feed_end() was
///   already called, even if a read failed after it.
/// - ESTALE (UAPI16_ERROR_ENDED): An earlier read failed and ended the
///   reader. The error describes that failure, with its record and its
///   file.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_reader_feed(
    reader: *mut uapi16_reader,
    data: *const c_void,
    size: usize,
    ret_taken: *mut usize,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorOut::new(reterr_error) };
    // SAFETY: by the rules of the caller `reader` is NULL or an object that
    // nothing else uses during the call.
    let reader = unsafe { reader.as_mut() };
    // SAFETY: by the rules of the caller `data` is NULL or valid for the read
    // of `size` bytes during the call.
    let bytes = unsafe { Bytes::new(data, size) };
    // SAFETY: by the rules of the caller `ret_taken` is NULL or valid for the
    // write of a size.
    let ret_taken = unsafe { Out::new(ret_taken) };
    let fed = match (reader, ret_taken.needed()) {
        // SAFETY: nothing frees the bytes during the call: the reader copies
        // those it takes, and frees nothing that it handed out.
        (Some(reader), Ok(ret_taken)) if reterr_error.is_clear() => unsafe { bytes.borrow() }
            .and_then(|bytes| reader.feed(bytes))
            .map(|taken| ret_taken.store(taken)),
        _ => Err(uapi16_error::misuse()),
    };
    reterr_error.returned(fed)
}

/// uapi16_reader_feed_end() marks the end of the input of a reader created
/// with uapi16_reader_new(). The reader then reads the rest of what it was
/// fed, and takes no more bytes. If the input ends before the trailer,
/// uapi16_reader_next() fails with EBADMSG. Calling
/// uapi16_reader_feed_end() again has no effect.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: The reader was not created with uapi16_reader_new().
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_reader_feed_end(reader: *mut uapi16_reader) -> c_int {
    // SAFETY: by the rules of the caller `reader` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_reader::change(reader, uapi16_reader::feed_end) }
}

/// uapi16_reader_set_verifier() sets a verifier, the callbacks in `ops`,
/// for the signature objects of the `n_mechanisms` mechanisms in
/// `mechanisms`, such as "pkcs7". The callbacks receive `userdata` as their
/// last argument. The read of the trailer then returns UAPI16_READ_END only
/// if the verifier returned UAPI16_VERDICT_VERIFIED for a signature object
/// of one of these mechanisms. With UAPI16_VERIFY_EVERY_MECHANISM, see
/// uapi16_reader_set_verify_flags(), each of the mechanisms needs such a
/// signature object. Signature objects of other mechanisms are not passed
/// to the verifier and do not count. A mechanism that is listed twice
/// counts once.
///
/// `ops->signed_part` receives the signed part in the same pieces as the
/// callback of uapi16_reader_set_signed_part_fn(), after that callback. The
/// reader calls `ops->verify` for each signature object of these
/// mechanisms, from the function that reads it:
/// uapi16_reader_next_signature(), before it returns the object, or
/// uapi16_reader_next(), which does not return it. By then
/// `ops->signed_part` has received the whole signed part. A signature
/// object whose verdict can no longer change the outcome is not passed to
/// the verifier: a signature object whose mechanism already has a
/// UAPI16_VERDICT_VERIFIED verdict, and, without
/// UAPI16_VERIFY_EVERY_MECHANISM, any signature object after the first such
/// verdict.
///
/// The callbacks run only inside the functions of the reader, and return
/// and fail as uapi16_signed_part_fn_t(3) and uapi16_verify_fn_t(3)
/// describe. `userdata` must stay valid until the reader is freed or a read
/// fails. The function copies `*ops` and the mechanisms, so one static
/// uapi16_verifier_ops_t can serve every reader. `size` is sizeof(*ops) as
/// compiled by the caller, see uapi16_verifier_ops_t(3).
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `mechanisms` or `ops` is NULL, or `n_mechanisms` is 0.
/// - EINVAL: A mechanism is NULL, is not UTF-8, or contains a Unicode
///   noncharacter.
/// - EINVAL: `ops->signed_part` or `ops->verify` is NULL.
/// - EINVAL: `size` is smaller than the first version of
///   uapi16_verifier_ops_t, or larger than PTRDIFF_MAX.
/// - E2BIG: `size` is larger than the uapi16_verifier_ops_t of this library,
///   and `*ops` sets a field that this library does not know.
/// - EINVAL: The reader already has a verifier.
/// - EINVAL: The reader has started reading, see uapi16_reader_next().
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_reader_set_verifier(
    reader: *mut uapi16_reader,
    mechanisms: *const *const c_char,
    n_mechanisms: usize,
    ops: *const uapi16_verifier_ops_t,
    size: usize,
    userdata: *mut c_void,
) -> c_int {
    // SAFETY: by the rules of the caller `mechanisms` is NULL or valid for
    // the read of `n_mechanisms` strings, which are copied here, before the
    // call borrows the reader, and `ops` is NULL or valid for the read of
    // `size` bytes, which are copied here as well.
    let (mechanisms, ops) = unsafe {
        (
            TextList::new(mechanisms, n_mechanisms).copy(),
            CallerOps::new(ops, size).read(),
        )
    };
    let verifier = ops.map(|(ops, later)| {
        // SAFETY: by the rules of the caller the callbacks of `ops` are NULL
        // or as uapi16_verifier_ops_t says, which take `userdata` until the
        // reader is freed or ended, and a reader that ended calls them no
        // more.
        let callbacks = unsafe {
            (
                SignedPartFn::new(ops.signed_part, userdata),
                VerifyFn::new(ops.verify, userdata),
            )
        };
        (callbacks, later)
    });
    // SAFETY: by the rules of the caller `reader` is NULL or an object that
    // nothing else uses during the call.
    unsafe {
        uapi16_reader::change(reader, |reader| {
            let ((signed_part, verify), later) = verifier?;
            reader.set_verifier(mechanisms?, signed_part, verify, later)
        })
    }
}

/// uapi16_reader_set_verify_flags() sets flags that change how the verdicts
/// of the verifier count. `flags` is a set of uapi16_verify_flag_t flags.
/// By default, one signature object for which the verifier returned
/// UAPI16_VERDICT_VERIFIED is enough.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EOPNOTSUPP: `flags` contains a bit that this version of the library
///   does not define.
/// - EINVAL: The reader has started reading, see uapi16_reader_next().
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_reader_set_verify_flags(
    reader: *mut uapi16_reader,
    flags: uapi16_verify_flags_t,
) -> c_int {
    // SAFETY: by the rules of the caller `reader` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_reader::change(reader, |reader| reader.set_verify_flags(flags)) }
}

/// uapi16_reader_set_max_signatures() limits the number of signature
/// objects that the reader reads, of any mechanism, to `max`. The default
/// is UAPI16_SIGNATURES_MAX_DEFAULT. UINT64_MAX allows any number, and 0
/// allows none. A read past the limit fails with E2BIG and ends the reader.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: The reader has started reading, see uapi16_reader_next().
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_reader_set_max_signatures(reader: *mut uapi16_reader, max: u64) -> c_int {
    // SAFETY: by the rules of the caller `reader` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_reader::change(reader, |reader| reader.set_max_signatures(max)) }
}

/// uapi16_reader_root() stores the root of the manifest in `*ret_root`: the
/// file object with the empty name. The root belongs to the reader, and
/// stays valid until the reader is freed. The caller must not change or
/// free it.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - ENODATA: uapi16_reader_next() has not returned UAPI16_READ_ROOT yet.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_reader_root(
    reader: *const uapi16_reader,
    ret_root: *mut *const uapi16_file_object,
) -> c_int {
    let root = |reference: &uapi16_reader| {
        reference.process.check()?;
        if !reference.has_root {
            return Err(uapi16_error::absent());
        }
        // SAFETY: `reference` is the object at `reader`, so its root is in
        // bounds of it. The pointer comes from `reader` itself and not from
        // `reference`: the caller keeps it, and the next call that changes
        // the reader takes the reader as a whole, which ends every pointer
        // that came from an earlier reference to it. The root does not
        // change once the reader has it.
        Ok(unsafe { &raw const (*reader).root })
    };
    // SAFETY: by the rules of the caller `reader` is NULL or an object that
    // nothing changes during the call, and `ret_root` is NULL or valid for
    // the write of what is stored there.
    unsafe { uapi16_reader::read(reader, ret_root, root) }
}

/// uapi16_reader_next() reads the next part of the manifest, and returns
/// what it read as a uapi16_read_t value: the root, a file object, the
/// start of the signature objects or the end of the manifest. After
/// UAPI16_READ_SIGNATURES_BEGIN, it reads and checks the signature objects
/// without returning them, and passes them to the verifier. It then returns
/// UAPI16_READ_END once it has read the trailer.
///
/// If it reads a file object, it stores it in `*ret_object`. `*ret_object`
/// must be NULL or point to a file object that the caller owns. If it is
/// NULL, the reader stores a new object there. Otherwise the reader clears
/// the object and fills it again, and the strings and bytes that its
/// getters returned before are no longer valid. So the caller can use one
/// object for the whole manifest. A call that does not return
/// UAPI16_READ_FILE leaves `*ret_object` unchanged. The caller owns the
/// object, even after a failure, and frees it with
/// uapi16_file_object_free().
///
/// The first call that does not fail with EINVAL or ECHILD starts the
/// reading, whatever it returns. The functions that configure the reader
/// fail with EINVAL after that.
///
/// Return value: a uapi16_read_t value on success, or a negative errno
/// value on failure.
///
/// Errors:
///
/// - EAGAIN: The file descriptor is nonblocking and has no data ready, or a
///   reader created with uapi16_reader_new() needs more input, see
///   uapi16_reader_feed(). The reader loses nothing, and the next call
///   continues the read. No error is stored, so the caller can pass the same
///   `reterr_error` again.
/// - EBADMSG (UAPI16_ERROR_MANIFEST): The manifest breaks a rule of the
///   specification, or ends before its trailer.
///   uapi16_error_manifest_problem(), uapi16_error_field() and
///   uapi16_error_record_number() return the rule, the field and the
///   record.
/// - E2BIG (UAPI16_ERROR_TOO_LARGE): A record is larger than
///   UAPI16_RECORD_SIZE_MAX.
/// - E2BIG (UAPI16_ERROR_TOO_MANY_SIGNATURES): The manifest has more
///   signature objects than uapi16_reader_set_max_signatures() allows.
/// - ENOKEY (UAPI16_ERROR_UNSIGNED): The reader has a verifier, and the
///   manifest has no signature object of any of its mechanisms, or, with
///   UAPI16_VERIFY_EVERY_MECHANISM, lacks one for at least one mechanism.
/// - EKEYREJECTED (UAPI16_ERROR_NOT_VERIFIED): The reader has a verifier,
///   and the verifier did not return UAPI16_VERDICT_VERIFIED for any
///   signature object, or, with UAPI16_VERIFY_EVERY_MECHANISM, for any
///   signature object of at least one mechanism.
/// - ESTALE (UAPI16_ERROR_ENDED): An earlier read failed and ended the
///   reader. The error describes that failure, with its record and its
///   file.
///
/// Notes: uapi16_reader_next() fails with EBADMSG for a name that repeats
/// the name directly before it, or the name of the directory whose entries it
/// follows, and for any duplicate name in a manifest that declares an
/// order. In a manifest that declares no order, the reader does not detect
/// other duplicates, and returns a second file object with the same name.
/// The specification says that a consumer should refuse duplicate names,
/// so a caller that builds a tree from the file objects must detect them
/// itself, or refuse a manifest whose root declares no order, see
/// uapi16_file_object_order().
///
/// A manifest whose root declares that it is not complete, see
/// uapi16_file_object_complete(), may leave out the file objects of
/// directories, and lists the file objects below such a directory
/// together. The reader takes a file object that is not in a directory
/// whose entries it is reading as one in a directory that the manifest
/// leaves out. It still fails with EBADMSG for a file object below one that
/// is not a directory and that comes right before it, for one that comes
/// right after file objects below it, and, if the root declares
/// UAPI16_COMPLETE_NO_DIR, for a directory. In a manifest that declares an
/// order, it also detects those where other file objects come between, and
/// the file objects of a directory that are not together, such as `a/y`
/// after `a/x` and `b`. In a manifest that declares no order, it detects
/// neither, just as it does not detect every duplicate name. A file object
/// below a directory that the manifest lists, but not among the file
/// objects that follow it right away, then does not inherit the window of
/// validity or the revocation of that directory, see
/// uapi16_file_object_check_validity(). A caller that needs the file
/// objects of a directory together, or that relies on the windows or the
/// revocations of directories, must refuse such a manifest if its root
/// declares no order.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_reader_next(
    reader: *mut uapi16_reader,
    ret_object: *mut *mut uapi16_file_object,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorOut::new(reterr_error) };
    // SAFETY: by the rules of the caller `reader` is NULL or an object that
    // nothing else uses during the call.
    let reader = unsafe { reader.as_mut() };
    // SAFETY: by the rules of the caller `ret_object` is NULL or valid for the
    // read and the write of a pointer, which is NULL or a file object that
    // nothing else uses during the call.
    let kept = unsafe { Refill::new(ret_object) };
    let read = match (reader, kept) {
        (Some(reader), Some(kept)) if reterr_error.is_clear() => reader.next(kept),
        _ => Err(uapi16_error::misuse().into()),
    };
    reterr_error.read(read)
}

/// uapi16_reader_next_signature() reads the next signature object of the
/// manifest, and returns UAPI16_READ_SIGNATURE, or UAPI16_READ_END once it
/// has read the trailer. It stores the signature object in
/// `*ret_signature`, which is handled like `*ret_object` of
/// uapi16_reader_next(), and the caller frees it with
/// uapi16_signature_object_free(). If the reader has a verifier and the
/// object has one of its mechanisms, the reader passes the object to the
/// verifier before the function returns.
///
/// The signature objects follow the file objects, so
/// uapi16_reader_next_signature() can only be called after
/// uapi16_reader_next() has returned UAPI16_READ_SIGNATURES_BEGIN or
/// UAPI16_READ_END. No signature covers a signature object, and its key and
/// its other fields are only hints, see uapi16_signature_object(3).
///
/// Return value: a uapi16_read_t value on success, or a negative errno
/// value on failure.
///
/// Errors:
///
/// - EINVAL (UAPI16_ERROR_INVALID_ARGUMENT): uapi16_reader_next() has not
///   returned UAPI16_READ_SIGNATURES_BEGIN or UAPI16_READ_END yet.
/// - EAGAIN: The file descriptor is nonblocking and has no data ready, or a
///   reader created with uapi16_reader_new() needs more input, see
///   uapi16_reader_feed(). The reader loses nothing, and the next call
///   continues the read. No error is stored, so the caller can pass the same
///   `reterr_error` again.
/// - EBADMSG (UAPI16_ERROR_MANIFEST): The manifest breaks a rule of the
///   specification, or ends before its trailer.
///   uapi16_error_manifest_problem(), uapi16_error_field() and
///   uapi16_error_record_number() return the rule, the field and the
///   record.
/// - E2BIG (UAPI16_ERROR_TOO_LARGE): A record is larger than
///   UAPI16_RECORD_SIZE_MAX.
/// - E2BIG (UAPI16_ERROR_TOO_MANY_SIGNATURES): The manifest has more
///   signature objects than uapi16_reader_set_max_signatures() allows.
/// - ENOKEY (UAPI16_ERROR_UNSIGNED): The reader has a verifier, and the
///   manifest has no signature object of any of its mechanisms, or, with
///   UAPI16_VERIFY_EVERY_MECHANISM, lacks one for at least one mechanism.
/// - EKEYREJECTED (UAPI16_ERROR_NOT_VERIFIED): The reader has a verifier,
///   and the verifier did not return UAPI16_VERDICT_VERIFIED for any
///   signature object, or, with UAPI16_VERIFY_EVERY_MECHANISM, for any
///   signature object of at least one mechanism.
/// - ESTALE (UAPI16_ERROR_ENDED): An earlier read failed and ended the
///   reader. The error describes that failure, with its record and its
///   file.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_reader_next_signature(
    reader: *mut uapi16_reader,
    ret_signature: *mut *mut uapi16_signature_object,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorOut::new(reterr_error) };
    // SAFETY: by the rules of the caller `reader` is NULL or an object that
    // nothing else uses during the call.
    let reader = unsafe { reader.as_mut() };
    // SAFETY: by the rules of the caller `ret_signature` is NULL or valid for
    // the read and the write of a pointer, which is NULL or a signature object
    // that nothing else uses during the call.
    let kept = unsafe { Refill::new(ret_signature) };
    let read = match (reader, kept) {
        (Some(reader), Some(kept)) if reterr_error.is_clear() => reader.next_signature(kept),
        _ => Err(uapi16_error::misuse().into()),
    };
    reterr_error.read(read)
}

/// uapi16_reader_free() frees `reader` and its root. `reader` may be NULL.
/// It does not close the file descriptor of uapi16_reader_open(), and the
/// caller may free the buffer of uapi16_reader_open_memory() once the
/// function returns.
///
/// Return value: NULL.
#[no_mangle]
pub(super) unsafe extern "C" fn uapi16_reader_free(reader: *mut uapi16_reader) -> *mut uapi16_reader {
    // SAFETY: by the rules of the caller `reader` is NULL or an object that
    // nothing uses any more.
    unsafe { uapi16_reader::free(reader) }
}
