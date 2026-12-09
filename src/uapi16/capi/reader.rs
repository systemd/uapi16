// SPDX-License-Identifier: LGPL-2.1-or-later
//! uapi16_reader, the reader of a manifest, and its functions.

use super::*;

/// Summary: read a manifest record by record
///
/// Reads a manifest record by record, and checks it. Made by
/// uapi16_reader_open(), uapi16_reader_open_memory() and
/// uapi16_reader_new(), and freed by uapi16_reader_free().
///
/// The reader checks every object against the rules of the specification,
/// and where it comes: right after the object of its directory, and in the
/// order the manifest declares. It keeps one record and a buffer of 64 KiB
/// in memory, whatever the size of the manifest, with the name of the last
/// file object and the windows of validity of the directories that object
/// is in: of each one with a window of its own or that is revoked, the
/// window and the length of its name, see
/// uapi16_file_object_check_validity(). It reads its descriptor once, so a
/// manifest can come through a pipe. A reader of memory reads the bytes it
/// borrows the same way, into that buffer a piece at a time, and never
/// keeps a copy of all of them. A fed reader has no buffer: it takes what
/// its caller feeds it up to the end of the record it reads, see
/// uapi16_reader_feed().
///
/// Making a reader reads nothing. uapi16_reader_next() reads, and says what
/// it read with a uapi16_read_t: UAPI16_READ_ROOT first, once it has read
/// the root, then the file objects. It returns UAPI16_READ_END once it has
/// read and checked the trailer: then the manifest is complete. Where
/// signature objects follow the file objects, it returns
/// UAPI16_READ_SIGNATURES_BEGIN first. A caller that wants them reads them
/// with uapi16_reader_next_signature() then. A caller that does not goes on
/// with uapi16_reader_next(), which passes over them.
///
/// The signature objects are checked and not verified: the library verifies
/// nothing. A caller that needs a signature sets a verifier before the first
/// read, see uapi16_reader_set_verifier(), and the reader returns
/// UAPI16_READ_END only once the verifier judged a signature object
/// UAPI16_VERDICT_VERIFIED. Until then, nothing the reader handed out counts.
///
/// The reader doesn't compare the file objects that share an inode token,
/// see uapi16_file_object_inode_token(): each says what it says. A caller
/// that makes their names hard links of one file compares each later one
/// with the first one of its token, and refuses one that says something
/// else about the file, such as its type, mode, owner, size or hash.
/// Otherwise a later name gets what the first one says, whatever it says
/// itself.
///
/// The reader hands the signed part of the manifest to the callback of its
/// caller as it reads it, see uapi16_reader_open(), and to its verifier,
/// see uapi16_reader_set_verifier().
///
/// Once one of the two failed to read an object, every later call of them
/// fails with UAPI16_ERROR_ENDED, and so does uapi16_reader_feed() before
/// uapi16_reader_feed_end(). The error says what the read failed with, and
/// names its record and its file as the error of the read did. EAGAIN of a
/// descriptor that does not block, and of a fed reader that needs to be
/// fed, is the exception: the reader lost nothing, also of the root, and
/// reads on with the next call.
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
    /// The trailer was read, so the manifest is complete.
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

/// Makes a reader of the manifest that the descriptor `fd` holds, and stores
/// it in `ret_reader`. It reads nothing: uapi16_reader_next() reads the root
/// first, and whatever is wrong with the manifest comes from there, as it
/// does where the descriptor holds nothing at all. The reader borrows `fd`
/// until it is freed: the caller keeps it open until then, and closes it
/// itself. A descriptor that does not block, such as a pipe that an event
/// loop waits on, works as well: where it has nothing right now,
/// uapi16_reader_next() returns -EAGAIN, and reads on with the next call.
///
/// The reader hands the signed part of the manifest to a callback of the
/// caller, see uapi16_reader_set_signed_part_fn(), and to its verifier.
///
/// Nothing the reader hands out is checked against a signature, and what
/// the objects say counts only once a signature checked out over the
/// signed part and the reader returned UAPI16_READ_END. A caller that
/// verifies sets a verifier, see uapi16_reader_set_verifier(): then
/// UAPI16_READ_END comes only for a manifest whose signature checked out,
/// from uapi16_reader_next() or uapi16_reader_next_signature(), whichever
/// read the trailer, and the caller needs no callback of its own, as the
/// verifier gets the signed part. Without one, a manifest that comes to
/// UAPI16_READ_END without UAPI16_READ_SIGNATURES_BEGIN is not signed.
/// The reader takes UAPI16_SIGNATURES_MAX_DEFAULT signature objects at
/// most, see uapi16_reader_set_max_signatures().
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

/// Makes a reader of the manifest of the `size` bytes at `data`, and stores
/// it in `ret_reader`. It reads nothing, as uapi16_reader_open() does. The
/// reader borrows the bytes and reads them a piece at a time, as it reads a
/// descriptor, and never copies all of them: the caller keeps them alive and
/// unchanged until uapi16_reader_free() returns, and it is the caller's
/// bug to free them or change them earlier. Nothing the reader hands out
/// points into them, so the file objects it read and the errors stay once
/// the bytes are gone. The reader is a reader as any other, and never
/// waits for more. A call that fails leaves the bytes with the caller.
///
/// The callback of uapi16_reader_set_signed_part_fn() gets the signed part
/// in the pieces of the buffer of the reader, not in the bytes of the
/// caller: they are the bytes the reader read.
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

/// Makes a reader that has no input of its own, and stores it in
/// `ret_reader`: its caller feeds it the manifest with uapi16_reader_feed(),
/// and says that it ended with uapi16_reader_feed_end(). It is for bytes
/// that come in callbacks of the caller, such as those of a download. Where
/// the reader needs more of them, uapi16_reader_next() returns -EAGAIN, as
/// for a descriptor that does not block, and reads on once it was fed. It
/// returns UAPI16_READ_END only after uapi16_reader_feed_end(): nothing may
/// follow the trailer, so the trailer is the last record only once the
/// input ended. It hands the signed part over as uapi16_reader_open() says.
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

/// Has the reader hand the signed part of the manifest to `fn` with
/// `userdata` as it reads it. The signed part is what the signature
/// objects sign: all that comes before the record separator of the first
/// of them, or in a manifest without one all that comes before the record
/// separator of the trailer. Those are the bytes as they are, from the
/// first one on: the record separators, empty records and whitespace, and
/// the objects of other media types that the reader passes over. A caller
/// verifies a signature over what `fn` gets, with a verifier of its own:
/// the library verifies nothing, and which keys to trust is up to the
/// caller. A real signature is over the signed part itself, as the
/// signature of CMS that fsmanifest makes, see SIGNING in fsmanifest(1). A
/// tool that derives the UUID or the volume serial number of a file system
/// from the manifest, as mkfs.erofs does, takes the SHA-256 hash of the
/// same bytes, so that the identifier stays when the manifest is signed.
///
/// `fn` gets them in order, each byte once, in pieces that are never empty
/// and never larger than UAPI16_RECORD_SIZE_MAX, so that an int holds the
/// size of each, as BIO_write() wants. It gets a piece once the reader took
/// what the piece belongs to, a record or what is between records, and
/// never anything past the signed part. The pieces are in a buffer of the
/// reader, never in memory of the caller. Once uapi16_reader_next() returned
/// UAPI16_READ_SIGNATURES_BEGIN or UAPI16_READ_END, `fn` has had all of the
/// signed part.
///
/// `fn` runs inside uapi16_reader_next(), on the thread that calls it, and
/// in no other call. It returns 0, or any other number that is not
/// negative, where it took the piece. A negative errno fails that
/// uapi16_reader_next() with UAPI16_ERROR_CALLBACK and that errno, and ends
/// the reader as a read that fails does: every later read fails with
/// UAPI16_ERROR_ENDED. -EAGAIN, -EWOULDBLOCK and -EINTR, which say that
/// nothing was lost, and a number below -4095 become -EIO, and the error
/// says what `fn` returned. So `userdata` lives until the reader is freed
/// or ended. `fn` may use the library on other objects, such as
/// uapi16_sha256_context_update() on its hash, but not on the reader, its free
/// function included, nor on anything the reader owns, such as the root
/// that uapi16_reader_root() returns, and it does not touch `*ret_object`
/// of the uapi16_reader_next() that runs it, as the rules at the top say.
/// It returns as functions do: no longjmp() out of it, and no C++
/// exception through it, which ends the process.
///
/// A reader takes one, before its first read, as it takes its verifier,
/// whose ops->signed_part gets each piece after `fn`. Fails with -EINVAL
/// for a `reader` or an `fn` that is NULL, with -ECHILD in a child after
/// fork(), and with -EINVAL for a reader that has one, and once the reader
/// read.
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

/// Gives a reader of uapi16_reader_new() the `size` bytes at `data`, or as
/// many of them as it takes now, and stores how many it took in
/// `ret_taken`. It takes them up to the end of the record it reads, so it
/// never keeps more than one record: the caller keeps the rest. Once it
/// took the end of a record it takes none until uapi16_reader_next() or
/// uapi16_reader_next_signature() returned -EAGAIN: then the reader has done
/// all it could with what it has, and the caller gives it the rest. The
/// bytes are copied, and the call reads nothing, so nothing about the
/// manifest fails it: what is wrong with it comes from the next read. It
/// never runs the callback of the reader.
///
/// Fails with -EINVAL where `reader` or `ret_taken` is NULL, where `data`
/// is NULL and `size` is not 0, for a reader that has an input of its own,
/// and after uapi16_reader_feed_end(), and with UAPI16_ERROR_ENDED where a
/// read failed and ended the reader: the error says what the read failed
/// with, and names its record and its file as the error of the read did.
/// The -EINVAL after uapi16_reader_feed_end() comes first, also where a
/// read failed.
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

/// Says that the input of a reader of uapi16_reader_new() ended: the reader
/// reads what it was fed to its end, and takes nothing more. A record that
/// is cut there is one of a manifest that is not complete. A second call
/// changes nothing. Fails with -EINVAL for NULL and for a reader that has
/// an input of its own.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_reader_feed_end(reader: *mut uapi16_reader) -> c_int {
    // SAFETY: by the rules of the caller `reader` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_reader::change(reader, uapi16_reader::feed_end) }
}

/// Makes the end of the manifest depend on the verdicts of a verifier: the
/// callbacks of `ops`, with `userdata`, for the signature objects of the
/// `n_mechanisms` mechanisms at `mechanisms`, such as "pkcs7". The read that
/// reaches the trailer returns UAPI16_READ_END only where a signature object
/// of one of them got UAPI16_VERDICT_VERIFIED. It fails with
/// UAPI16_ERROR_UNSIGNED where no signature object of them came, and with
/// UAPI16_ERROR_NOT_VERIFIED where none got that verdict, and either ends
/// the reader. With UAPI16_VERIFY_EVERY_MECHANISM, see
/// uapi16_reader_set_verify_flags(), each of the mechanisms needs such a
/// signature object of its own. Signature objects of other mechanisms reach
/// no verifier, and never count.
///
/// ops->signed_part gets the signed part, in the pieces the callback of the
/// reader gets it, see uapi16_reader_open(), after that callback where the
/// reader has one. ops->verify judges each signature object of the
/// mechanisms inside the call that consumes it:
/// uapi16_reader_next_signature(), which hands it out after, or
/// uapi16_reader_next(), which passes over it. By then ops->signed_part had
/// all of the signed part, so the verifier judges against what it took. A
/// signature object whose verdict can't change the end any more reaches no
/// verifier: one of a mechanism that has a signature object that got
/// UAPI16_VERDICT_VERIFIED, and without UAPI16_VERIFY_EVERY_MECHANISM any
/// once one did.
///
/// The callbacks run only inside the calls of the reader, return and fail as
/// uapi16_signed_part_fn_t and uapi16_verify_fn_t say, and get `userdata`,
/// which lives until the reader is freed or ended. The call copies `*ops`
/// and the mechanisms, so one static const uapi16_verifier_ops_t serves
/// every reader, each with a `userdata` of its own. `size` is sizeof(*ops)
/// as the caller has it, see uapi16_verifier_ops_t.
///
/// A reader takes one verifier, before its first read. Fails with -EINVAL
/// for a `reader`, a list, a mechanism or `ops` that is NULL, for no
/// mechanism, a mechanism that is not UTF-8 or that no signature object can
/// have, one with a noncharacter, an ops->signed_part or an ops->verify that
/// is NULL, and a `size` below that of the first uapi16_verifier_ops_t;
/// with -E2BIG for a larger uapi16_verifier_ops_t that sets a field this
/// library doesn't know; with -ECHILD in a child after fork(); and with
/// -EINVAL for a reader that has a verifier, and once the reader read. A
/// mechanism that comes twice counts once.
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

/// Sets how the verdicts of the verifier count, as the set of
/// uapi16_verify_flag_t `flags`: without UAPI16_VERIFY_EVERY_MECHANISM, one
/// signature object judged UAPI16_VERDICT_VERIFIED is enough. A bit that is no
/// flag of this library fails with -EOPNOTSUPP, as a flag of a later one.
/// Fails with -EINVAL for NULL, with -ECHILD in a child after fork(), and
/// with -EINVAL once the reader read, see uapi16_reader_set_max_signatures().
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

/// Sets how many signature objects the reader takes at most, of any
/// mechanism, to `max`, UAPI16_SIGNATURES_MAX_DEFAULT unless set: the read of
/// one more fails with UAPI16_ERROR_TOO_MANY_SIGNATURES, and ends the reader.
/// UINT64_MAX takes any number, and 0 none. A writer writes as many, see
/// uapi16_writer_set_max_signatures().
///
/// A reader is configured before its first read, so that nothing it reads
/// chooses or relaxes what it checks. Fails with -EINVAL for NULL, with
/// -ECHILD in a child after fork(), and with -EINVAL once the reader read:
/// once a uapi16_reader_next() got past the checks of what it is given and
/// of its process, whatever it returned, -EAGAIN included.
/// uapi16_reader_feed() reads nothing.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_reader_set_max_signatures(reader: *mut uapi16_reader, max: u64) -> c_int {
    // SAFETY: by the rules of the caller `reader` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_reader::change(reader, |reader| reader.set_max_signatures(max)) }
}

/// Stores the root of the manifest in `ret_root`: an object with the empty
/// name. It belongs to the reader and lives until the reader is freed.
/// -ENODATA before uapi16_reader_next() returned UAPI16_READ_ROOT.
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

/// Reads on, and returns what it read as a uapi16_read_t, or a negative
/// errno. The first call that gets past the checks of what it is given and
/// of its process ends the time in which the reader can be configured, see
/// uapi16_reader_set_verifier(), whatever it returns:
///
/// - UAPI16_READ_ROOT: the root was read and checked. This comes first,
///   once, and uapi16_reader_root() has the root from now on.
/// - UAPI16_READ_FILE: one file object, which is in `*ret_object`.
/// - UAPI16_READ_SIGNATURES_BEGIN: the file objects have ended, and signature
///   objects follow. The next call passes over them, and checks them, and
///   the verifier judges them, see uapi16_reader_set_verifier().
/// - UAPI16_READ_END: the trailer was read and checked, and the manifest is
///   complete, and so is the verdict where the reader has a verifier. Every
///   later call returns this again.
/// - -EAGAIN: the descriptor does not block and has nothing right now, or
///   a fed reader needs to be fed, see uapi16_reader_feed(). The reader
///   lost nothing, and reads on with the next call. This is the one failure
///   that stores no error in `reterr_error`: a loop that waits for the
///   descriptor or the bytes gets it once a record, and passes the same
///   pointer to NULL again.
///
/// The read that reaches the trailer fails with UAPI16_ERROR_UNSIGNED or
/// UAPI16_ERROR_NOT_VERIFIED where a signature the verifier needs did not
/// come or did not check out, see uapi16_reader_set_verifier(), and the read
/// of a signature object past uapi16_reader_set_max_signatures() with
/// UAPI16_ERROR_TOO_MANY_SIGNATURES. Each ends the reader, and none is ever
/// -EAGAIN.
///
/// `ret_object` points to NULL or to a file object of the caller. Where it
/// points to NULL, a file object that is read is stored there as a new object.
/// Where it points to an object, that object is cleared and filled again,
/// and nothing of what it held before is left: the strings and bytes its
/// getters returned before are gone with it. So one object serves a whole
/// loop, as the buffer of getline() does. A call that reads no file object
/// leaves `*ret_object` as it is, one that returns UAPI16_READ_ROOT as well:
/// the root is no object of the caller. The object stays the caller's, to
/// free with uapi16_file_object_free(), also after a call that failed.
///
/// A name that comes again right after itself, or right after the entries
/// of the directory it names, fails the read with UAPI16_ERROR_MANIFEST,
/// and so does one that comes again later in a manifest that declares an
/// order. In a manifest that declares no order, the reader does not find a
/// name that comes again later, and hands it out once more. The
/// specification says a consumer should refuse a name that comes twice: a
/// caller that builds a tree from the file objects finds such a name
/// itself, or refuses a manifest whose root declares no order, see
/// uapi16_file_object_order(). Where a directory comes again so, its later
/// record gives the window of validity that the entries that follow it
/// inherit.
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

/// Reads the next signature object, and returns what it read as a
/// uapi16_read_t, or a negative errno:
///
/// - UAPI16_READ_SIGNATURE: one signature object, which is in
///   `*ret_signature`. Where its mechanism is one of the verifier's, the
///   verifier judged it before, see uapi16_reader_set_verifier().
/// - UAPI16_READ_END: the trailer was read and checked, and the manifest is
///   complete, and so is the verdict where the reader has a verifier. Every
///   later call returns this again.
/// - -EAGAIN, without an error in `reterr_error`, as of
///   uapi16_reader_next().
///
/// It fails at the trailer and past the most signature objects as
/// uapi16_reader_next() does. The signature objects come after the file
/// objects: a call before uapi16_reader_next() returned
/// UAPI16_READ_SIGNATURES_BEGIN or UAPI16_READ_END fails with -EINVAL.
/// `ret_signature` points to NULL or to a signature object of the caller,
/// and is used as uapi16_reader_next() uses its `ret_object`. The object is
/// freed with uapi16_signature_object_free(). No signature covers it: its
/// key and its other fields are hints, see uapi16_signature_object.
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

/// Frees a reader, and its root with it. NULL is fine. Returns NULL. The
/// descriptor of the caller stays open.
#[no_mangle]
pub(super) unsafe extern "C" fn uapi16_reader_free(reader: *mut uapi16_reader) -> *mut uapi16_reader {
    // SAFETY: by the rules of the caller `reader` is NULL or an object that
    // nothing uses any more.
    unsafe { uapi16_reader::free(reader) }
}
