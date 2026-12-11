// SPDX-License-Identifier: LGPL-2.1-or-later
//! Reading a manifest from a [`Read`]: a [`Reader`] feeds a [`Decoder`].

use std::io::{self, BufRead, BufReader, Read, Write};
use std::iter::FusedIterator;

use crate::decoder::{Decoder, Step};
use crate::error::{Error, ErrorKind};
use crate::object::{FileObject, RootObject, SignatureObject};
use crate::verify::{self, Gate, ManifestVerified, SignatureVerifier, Unverified, Verdict, VerifyFlags};

/// How much is read from the input at a time.
pub(crate) const READ_SIZE: usize = 64 * 1024;

/// An object of a manifest, as a [`Reader`] hands it out.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Object {
    /// The root file object. It comes first, once. Nothing checked it
    /// against a signature: see [`Unverified`].
    Root(Unverified<Box<RootObject>>),
    /// A file object, as unverified as the root.
    File(Unverified<Box<FileObject>>),
    /// A signature object. It comes after the last file object. No
    /// signature covers it, and none ever will: its fields are hints, see
    /// [`SignatureObject`].
    Signature(SignatureObject),
}

/// Reads a manifest record by record.
///
/// The reader is an iterator over the objects of the manifest: the root
/// file object first, as [`Object::Root`], then the file objects and the
/// signature objects that follow. It ends after the trailer object.
/// Objects of a media type the specification does not have are passed
/// over, as it asks. [`Reader::open`] reads nothing, so whatever is wrong
/// with the manifest, also with its root, comes from the first call of
/// [`Reader::next`].
///
/// The reader keeps one record and the name of the last file object in
/// memory, and the windows of validity of the directories that object is
/// in, which the objects in them inherit, see
/// [`FileObject::check_validity`](crate::FileObject::check_validity): of
/// each one that has a window of its own or is revoked, the window and the
/// length of its name. It reads its input through a buffer of 64 KiB, a
/// slice of bytes as well, and never keeps the whole manifest. It checks
/// every object against the rules of the specification, and the order of
/// the objects: the file objects in tree order, each right after the
/// object of its directory, or with the other objects below a directory
/// that the manifest leaves out, see below, then signature objects, then
/// the trailer, and nothing behind it. A file object has no field of a
/// feature the manifest does not record, and the reader fills in what the
/// features say about the fields it does not have, see
/// [`Features`](crate::Features) and [`FilledIn`](crate::FilledIn): a flag
/// the manifest records is cleared, a file is not read-only and has no
/// extended attributes, a regular file has the flags of its partition
/// cleared, see [`GptPartition`](crate::GptPartition), and the file system
/// of the root has the empty label.
///
/// A name that comes again right after the entries of the directory it
/// names is an error, a name that comes again later only if the manifest
/// declares an order in `order`. Then every name has to come after the one
/// before it, and none can come twice. A consumer that relies on the order
/// checks that the manifest declares it, see [`RootObject::order`].
///
/// So in a manifest that declares no order, the reader does not find a
/// name that comes again later, and hands it out once more. The
/// specification says a consumer should refuse a name that comes twice: one
/// that builds a tree from the file objects finds such a name itself, or
/// requires an order. Where a directory comes again so, its later record
/// gives the window of validity that the entries that follow it inherit.
///
/// A manifest that is not complete, see [`RootObject::complete`], may leave
/// out the objects of directories, and lists the objects below such a
/// directory together. The reader takes an object that is not in a
/// directory whose entries it is reading as one in a directory that the
/// manifest leaves out, and the object inherits the windows of the
/// directories it is in that the manifest lists. It refuses an object below
/// a file that is not a directory and that comes right before it, one that
/// comes right after objects below it, and a directory where `complete` is
/// `no-dir`. In a manifest that declares an order, the names have to
/// increase, so the reader also finds those where other objects come
/// between, and the objects of a directory that do not come together. In
/// one that declares none, it finds neither, as it does not find a name
/// that comes again later: it hands out `a/y` in `a/x, b, a/y`. An object
/// below a directory that the manifest lists, but not among the objects
/// that follow it right away, inherits neither the window nor the
/// revocation of that directory then, as `a/y` where the manifest listed
/// `a` before `a/x`. A consumer that needs the objects of a directory
/// together, or that relies on the windows or the revocation of
/// directories, requires the code point order in a manifest that is not
/// complete.
///
/// The reader doesn't compare the file objects that share an inode token,
/// see [`FileObject::inode_token`](crate::FileObject::inode_token): each
/// says what it says. A consumer that makes their names hard links of one
/// file compares each later one with the first one of its token, and
/// refuses one that says something else about the file, such as its type,
/// mode, owner, size or hash. Otherwise a later name gets what the first
/// one says, whatever it says itself.
///
/// Once the reader returned an error it returns nothing more, and
/// [`Reader::feed`] fails with an error of the kind [`ErrorKind::Ended`]
/// that says what that error said, about its record and its file. An error
/// of the kind [`WouldBlock`](io::ErrorKind::WouldBlock) from the input is
/// the exception: the reader lost nothing, and reads on when it is asked
/// again. That holds from the first byte of the manifest on, so a reader
/// reads an input that does not block, such as a pipe of an event loop,
/// as far as it has come.
///
/// So the reader returns None after the trailer object, and also after an
/// error. A loop that stops at the first error, such as `while let
/// Some(Ok(object)) = reader.next()`, or that passes over errors, as
/// `.flatten()` does, ends the same way for a manifest that it read to its
/// end and for one that is truncated or broken. [`Reader::is_at_end`] tells
/// them apart.
///
/// A manifest comes from outside and may be anything. No record is larger
/// than [`MAX_RECORD_SIZE`] with its record separator, and reading takes
/// time in proportion to the size of the input. The reader takes
/// [`DEFAULT_MAX_SIGNATURES`] signature objects at most, unless
/// [`Reader::set_max_signatures`] says otherwise before the first read.
///
/// The reader verifies no signature itself. A caller that needs one gives
/// it a verifier, see [`Reader::open_with_verifier`]: then it ends the
/// manifest only where the verdicts of the verifier allow it. Until then,
/// nothing it handed out counts.
///
/// ```
/// use uapi16::{Object, Reader};
///
/// let manifest = concat!(
///     "\x1e{\"mediaType\":\"application/vnd.uapi.16.manifest\"}\n",
///     "\x1e{\"name\":\"a\",\"size\":3}\n",
///     "\x1e{\"name\":\"b\",\"type\":\"dir\"}\n",
///     "\x1e{\"mediaType\":\"application/vnd.uapi.16.trailer\"}\n",
/// );
/// let mut names = Vec::new();
/// // Nothing verifies this manifest, so its objects say what they say
/// // unverified.
/// for object in Reader::open(manifest.as_bytes()) {
///     match object? {
///         Object::Root(root) => assert_eq!(root.unverified().order(), None),
///         Object::File(object) => names.push(object.unverified().name().to_owned()),
///         _ => {}
///     }
/// }
/// assert_eq!(names, ["a", "b"]);
/// # Ok::<(), uapi16::Error>(())
/// ```
///
/// [`DEFAULT_MAX_SIGNATURES`]: crate::DEFAULT_MAX_SIGNATURES
/// [`MAX_RECORD_SIZE`]: crate::MAX_RECORD_SIZE
#[derive(Debug)]
pub struct Reader<R, T = io::Sink> {
    input: BufReader<R>,
    decoder: Decoder,
    /// The number of the reader, which the objects it hands out and its
    /// proof carry, see [`Unverified`].
    number: u64,
    /// The root file object, once the reader read it.
    root: Option<Unverified<Box<RootObject>>>,
    /// The read whose error ended the reading, if one did: every error but
    /// one of the kind WouldBlock of the input, which ends nothing.
    failed: Option<FailedRead>,
    /// Whether the reader read the trailer object, see
    /// [`Reader::is_at_end`].
    at_end: bool,
    /// What the reader counts of the signature objects, and the verdicts
    /// of its verifier, see [`Reader::open_with_verifier`].
    gate: Gate,
    /// How the tee judges a signature object, where it is the verifier of
    /// the reader: its [`SignatureVerifier::verify`], which
    /// [`Reader::open_with_verifier`] takes where it knows that it has one,
    /// so that the iterator needs no more of the tee than [`Write`].
    judge: Option<fn(&mut T, &SignatureObject) -> io::Result<Verdict>>,
    /// The error of a verifier that the reader can't take, which its first
    /// read returns.
    refused: Option<Error>,
    /// What the signed part of the manifest goes to, see
    /// [`Reader::open_with_tee`].
    tee: T,
}

/// A read of a [`Reader`] that failed and ended the reading: the record
/// its error is about, where it is about one, the file object it names,
/// where it names one, and what that error said.
#[derive(Debug)]
struct FailedRead {
    record_number: Option<u64>,
    name: Option<String>,
    message: String,
}

impl FailedRead {
    /// The read that failed with `error`.
    fn new(error: &Error) -> FailedRead {
        FailedRead {
            record_number: error.record_number(),
            name: error.name().map(str::to_owned),
            message: format!("an earlier read failed: {}", error.message()),
        }
    }

    /// The error of a call that comes after the read: one of the kind
    /// Ended about the record and the file object of the read, which says
    /// what the read failed with.
    fn error(&self) -> Error {
        let error = Error::new(ErrorKind::Ended, self.message.clone()).in_record(self.record_number);
        match &self.name {
            Some(name) => error.named(name.as_str()),
            None => error,
        }
    }
}

impl<R: Read> Reader<R> {
    /// A reader of the manifest that `input` holds. It reads nothing yet:
    /// the first call of [`Reader::next`] reads the root file object and
    /// returns it as [`Object::Root`].
    pub fn open(input: R) -> Reader<R> {
        Reader::open_with_tee(input, io::sink())
    }
}

/// The input of a reader that has none of its own, which its caller feeds
/// with [`Reader::feed`], see [`Reader::new`]. As a [`Read`] it has nothing
/// yet, an error of the kind [`WouldBlock`](io::ErrorKind::WouldBlock),
/// until [`Reader::feed_end`] says that the input ended, and it is at its
/// end after that.
#[derive(Debug, Default)]
pub struct Fed {
    /// Whether the input ended.
    ended: bool,
}

impl Fed {
    /// Whether the input ended.
    #[cfg(feature = "capi")]
    pub(crate) fn has_ended(&self) -> bool {
        self.ended
    }

    /// Says that the input ended.
    #[cfg(feature = "capi")]
    pub(crate) fn end(&mut self) {
        self.ended = true;
    }
}

impl Read for Fed {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        if self.ended {
            return Ok(0);
        }
        Err(io::ErrorKind::WouldBlock.into())
    }
}

impl Reader<Fed> {
    /// A reader of a manifest that its caller feeds, such as one whose
    /// bytes come in the callbacks of a download. [`Reader::feed`] gives
    /// it the bytes and [`Reader::feed_end`] says that they ended. Where it
    /// needs more of them, [`Reader::next`] returns an error of the kind
    /// [`WouldBlock`](io::ErrorKind::WouldBlock), after which it reads on
    /// as any reader does. It returns the end of the manifest only after
    /// [`Reader::feed_end`]: nothing may follow the trailer object, so the
    /// trailer is the last record only once the input ended.
    ///
    /// ```
    /// use std::io::{self, ErrorKind};
    /// use uapi16::{Object, Reader};
    ///
    /// let manifest = concat!(
    ///     "\x1e{\"mediaType\":\"application/vnd.uapi.16.manifest\"}\n",
    ///     "\x1e{\"name\":\"a\",\"size\":3}\n",
    ///     "\x1e{\"mediaType\":\"application/vnd.uapi.16.trailer\"}\n",
    /// );
    /// let mut reader = Reader::new();
    /// let mut names = Vec::new();
    /// // The bytes come in pieces of 5, as a download might hand them over.
    /// for mut piece in manifest.as_bytes().chunks(5) {
    ///     while !piece.is_empty() {
    ///         let taken = reader.feed(piece)?;
    ///         piece = &piece[taken..];
    ///         // Read what was fed, up to the next record that needs more.
    ///         for object in &mut reader {
    ///             match object {
    ///                 Ok(Object::File(file)) => names.push(file.unverified().name().to_owned()),
    ///                 Ok(_) => {}
    ///                 Err(e) if e.io_error().map(io::Error::kind) == Some(ErrorKind::WouldBlock) => break,
    ///                 Err(e) => return Err(e),
    ///             }
    ///         }
    ///     }
    /// }
    /// reader.feed_end();
    /// for object in &mut reader {
    ///     object?;
    /// }
    /// assert_eq!(names, ["a"]);
    /// # Ok::<(), uapi16::Error>(())
    /// ```
    pub fn new() -> Reader<Fed> {
        Reader::new_with_tee(io::sink())
    }
}

impl Default for Reader<Fed> {
    /// [`Reader::new`].
    fn default() -> Reader<Fed> {
        Reader::new()
    }
}

impl<T: Write> Reader<Fed, T> {
    /// A reader of a manifest that its caller feeds, as [`Reader::new`]
    /// makes one, that hands the signed part of the manifest to `tee`, see
    /// [`Reader::open_with_tee`].
    pub fn new_with_tee(tee: T) -> Reader<Fed, T> {
        // The reader feeds the decoder what it is fed itself, so a buffer
        // would hold nothing.
        Reader::unbuffered(Fed::default(), tee)
    }

    /// Gives the reader the bytes `bytes`, or as many of them as it takes
    /// now, and returns how many it took. It takes them up to the end of
    /// the record it reads, so it never keeps more than one record, of at
    /// most [`MAX_RECORD_SIZE`] bytes: the caller keeps the rest. Once it
    /// took the end of a record it takes none until [`Reader::next`]
    /// returned an error of the kind
    /// [`WouldBlock`](io::ErrorKind::WouldBlock): then the reader has done
    /// all it could with what it has. The bytes are copied. Nothing is read
    /// here, so nothing about the manifest fails this: what is wrong with
    /// it comes from the next call of [`Reader::next`].
    ///
    /// Fails with an error of the kind [`ErrorKind::InvalidArgument`] after
    /// [`Reader::feed_end`], and with one of the kind [`ErrorKind::Ended`]
    /// where an error ended the reading, which says what that error said,
    /// about its record and its file. The one after [`Reader::feed_end`]
    /// comes first, also where an error ended the reading.
    ///
    /// [`MAX_RECORD_SIZE`]: crate::MAX_RECORD_SIZE
    pub fn feed(&mut self, bytes: &[u8]) -> Result<usize, Error> {
        if self.input.get_ref().ended {
            let message = "the input of the reader ended, and it accepts no further input".to_string();
            return Err(Error::new(ErrorKind::InvalidArgument, message));
        }
        self.check_ended()?;
        Ok(self.feed_decoder(bytes))
    }

    /// Says that the input ended: the reader reads what it has to its end,
    /// and takes nothing more. Where the input ends before the trailer, the
    /// manifest is truncated, and the reader refuses it.
    pub fn feed_end(&mut self) {
        self.input.get_mut().ended = true;
    }
}

impl<T: Write + SignatureVerifier> Reader<Fed, T> {
    /// A reader that its caller feeds, as [`Reader::new`] makes one, with a
    /// verifier as [`Reader::open_with_verifier`] has it.
    pub fn new_with_verifier(verifier: T) -> Reader<Fed, T> {
        let mut reader = Reader::new_with_tee(verifier);
        reader.take_verifier();
        reader
    }
}

impl<R: Read, T: Write + SignatureVerifier> Reader<R, T> {
    /// A reader of the manifest that `input` holds, as
    /// [`Reader::open_with_tee`] makes one, whose tee `verifier` judges the
    /// signature objects of its mechanisms, see [`SignatureVerifier`]. The
    /// reader returns None after the trailer object only where a signature
    /// object got [`Verdict::Verified`]: otherwise its last item is an error
    /// of the kind [`ErrorKind::NotVerified`], or [`ErrorKind::Unsigned`]
    /// where none of the verifier's mechanisms came, which ends the reading.
    /// So a reader with a verifier is at the end, see [`Reader::is_at_end`],
    /// only where its verdict held as well.
    ///
    /// The verifier gets each signature object of its mechanisms before the
    /// reader returns it, once, and not once its verdict can't change the
    /// outcome any more: after one got [`Verdict::Verified`], or after one
    /// of its own mechanism did with [`VerifyFlags::EVERY_MECHANISM`], see
    /// [`Reader::set_verify_flags`]. By then the verifier had all of the
    /// signed part, as the tee of the reader. Signature objects of other
    /// mechanisms never reach it, and never count.
    ///
    /// A verifier of no mechanism, or of one that no signature object can
    /// have, verifies nothing: the first call of [`Reader::next`] fails with
    /// an error of the kind [`ErrorKind::InvalidArgument`], which ends the
    /// reading.
    ///
    /// Nothing the reader hands out is checked against a signature until it
    /// returned None after the trailer object: the root file object and the
    /// file objects come as [`Unverified`], which [`Reader::verified`] takes
    /// them out of then. A caller stages them until then, or acts on them
    /// through [`Unverified::unverified`] and undoes what it did where the
    /// reading ends in an error. Here the verifier is the stand-in of the
    /// examples, which vouches for nothing:
    ///
    /// ```
    /// use std::io::{self, Write};
    /// use uapi16::{Object, Reader, SignatureObject, SignatureVerified, SignatureVerifier, Verdict};
    ///
    /// /// The stand-in of the examples: it counts the signed part, and takes a
    /// /// signature whose data is that count as text. That vouches for nothing.
    /// #[derive(Default)]
    /// struct StandIn(u64);
    ///
    /// impl Write for StandIn {
    ///     fn write(&mut self, piece: &[u8]) -> io::Result<usize> {
    ///         self.0 += piece.len() as u64;
    ///         Ok(piece.len())
    ///     }
    ///
    ///     fn flush(&mut self) -> io::Result<()> {
    ///         Ok(())
    ///     }
    /// }
    ///
    /// impl SignatureVerifier for StandIn {
    ///     fn mechanisms(&self) -> Vec<String> {
    ///         vec!["x-example".to_string()]
    ///     }
    ///
    ///     fn verify(&mut self, signature: &SignatureObject) -> io::Result<Verdict> {
    ///         Ok(match signature.data() == Some(format!("{} bytes", self.0).as_bytes()) {
    ///             true => Verdict::Verified(SignatureVerified::assertion()),
    ///             false => Verdict::Bad,
    ///         })
    ///     }
    /// }
    ///
    /// // The data is "73 bytes" in Base64, the length of the signed part.
    /// let manifest = concat!(
    ///     "\x1e{\"mediaType\":\"application/vnd.uapi.16.manifest\"}\n",
    ///     "\x1e{\"name\":\"a\",\"size\":3}\n",
    ///     "\x1e{\"mediaType\":\"application/vnd.uapi.16.signature\",\"mechanism\":\"x-example\",\"data\":\"NzMgYnl0ZXM=\"}\n",
    ///     "\x1e{\"mediaType\":\"application/vnd.uapi.16.trailer\"}\n",
    /// );
    /// let mut reader = Reader::open_with_verifier(manifest.as_bytes(), StandIn::default());
    /// let mut staged = Vec::new();
    /// for object in &mut reader {
    ///     if let Object::File(file) = object? {
    ///         staged.push(file);
    ///     }
    /// }
    /// // None came after the trailer, and the stand-in took a signature: the
    /// // reader gives the proof, which takes the objects out.
    /// let proof = reader.verified()?;
    /// let mut names = Vec::new();
    /// for file in staged {
    ///     names.push(file.into_verified(&proof)?.into_name());
    /// }
    /// assert_eq!(names, ["a"]);
    /// # Ok::<(), uapi16::Error>(())
    /// ```
    pub fn open_with_verifier(input: R, verifier: T) -> Reader<R, T> {
        let mut reader = Reader::open_with_tee(input, verifier);
        reader.take_verifier();
        reader
    }

    /// Takes the tee as the verifier of the reader: its mechanisms, which
    /// the reader asks it for once, and how it judges. A verifier that the
    /// reader can't take is refused at its first read.
    fn take_verifier(&mut self) {
        match self.gate.set_verifier(self.tee.mechanisms()) {
            Ok(()) => self.judge = Some(T::verify),
            Err(e) => self.refused = Some(e),
        }
    }
}

impl<R: Read, T: Write> Reader<R, T> {
    /// A reader of the manifest that `input` holds, as [`Reader::open`]
    /// makes one, that hands the signed part of the manifest to `tee` as it
    /// reads it. The signed part is what the signature objects sign: all
    /// that comes before the record separator of the first of them, or in
    /// a manifest without one all that comes before the record separator
    /// of the trailer object. That is the bytes as they are, from the first
    /// one on: the record separators, empty records and whitespace, and
    /// the objects of other media types that the reader passes over.
    ///
    /// The tee gets them in order, each byte once, in pieces that are never
    /// empty and never larger than [`MAX_RECORD_SIZE`]. It gets each piece
    /// once the reader took what it belongs to, a record or what is between
    /// records, from the reader's own buffer, and never more than the
    /// signed part. Once [`Reader::next`] returned the first signature
    /// object, or None in a manifest without one, the tee has had all of
    /// it. So a caller that verifies a signature has its verifier take what
    /// its tee gets, and checks the signature objects with it, as
    /// [`Reader::open_with_verifier`] does, which counts the verdicts as
    /// well. What the objects say counts only once a signature checked out
    /// and the reader returned None after the trailer, see
    /// [`Reader::is_at_end`]: the reader can still refuse the manifest
    /// after the first signature object, such as for a trailer that is none.
    /// A manifest that ends without a signature object is not signed.
    ///
    /// The crate verifies no signature: that, and which keys to trust, is
    /// up to the caller. A real signature is over the signed part itself,
    /// as the signature of CMS that fsmanifest makes, see SIGNING in
    /// fsmanifest(1). In the example the tee keeps the signed part, and the
    /// signature is a stand-in under the mechanism `x-example`, its length,
    /// which vouches for nothing.
    ///
    /// A tee that fails fails the call of [`Reader::next`] that handed it
    /// the piece, with an error of the kind [`ErrorKind::Callback`], and
    /// ends the reading. A tee that would block ends it as well, unlike an
    /// input that would block: [`Error::io_error`] of the error is one of
    /// the kind Other then, which has the error of the tee as its source.
    ///
    /// ```
    /// use uapi16::{Object, Reader};
    ///
    /// let signed = concat!(
    ///     "\x1e{\"mediaType\":\"application/vnd.uapi.16.manifest\"}\n",
    ///     "\x1e{\"name\":\"a\",\"size\":3}\n",
    /// );
    /// // The data is "73 bytes" in Base64.
    /// let manifest = format!(
    ///     "{}{}{}",
    ///     signed,
    ///     "\x1e{\"mediaType\":\"application/vnd.uapi.16.signature\",\"mechanism\":\"x-example\",\"data\":\"NzMgYnl0ZXM=\"}\n",
    ///     "\x1e{\"mediaType\":\"application/vnd.uapi.16.trailer\"}\n",
    /// );
    /// let mut reader = Reader::open_with_tee(manifest.as_bytes(), Vec::new());
    /// let mut signatures = Vec::new();
    /// for object in &mut reader {
    ///     if let Object::Signature(signature) = object? {
    ///         signatures.push(signature);
    ///     }
    /// }
    /// // The reader returned None after the trailer: it read the manifest
    /// // to its end, and the tee had all that the signatures sign.
    /// assert!(reader.is_at_end());
    /// let (_, teed) = reader.into_parts();
    /// assert_eq!(teed, signed.as_bytes());
    /// let stand_in = format!("{} bytes", teed.len());
    /// assert_eq!(signatures[0].data(), Some(stand_in.as_bytes()));
    /// # Ok::<(), uapi16::Error>(())
    /// ```
    ///
    /// [`Error::io_error`]: crate::Error::io_error
    /// [`MAX_RECORD_SIZE`]: crate::MAX_RECORD_SIZE
    pub fn open_with_tee(input: R, tee: T) -> Reader<R, T> {
        Reader::with_capacity(READ_SIZE, input, tee)
    }

    /// A reader of `input` without a buffer, for an input that is fed:
    /// [`Fed`], and the input of the C API, which is fed for its fed
    /// reader, as [`Reader::new`] has it.
    pub(crate) fn unbuffered(input: R, tee: T) -> Reader<R, T> {
        Reader::with_capacity(0, input, tee)
    }

    /// A reader of `input` through a buffer of `capacity` bytes, which
    /// hands the signed part to `tee`.
    fn with_capacity(capacity: usize, input: R, tee: T) -> Reader<R, T> {
        Reader {
            input: BufReader::with_capacity(capacity, input),
            decoder: Decoder::new(),
            number: verify::reader_number(),
            root: None,
            failed: None,
            at_end: false,
            gate: Gate::new(),
            judge: None,
            refused: None,
            tee,
        }
    }

    /// How many bytes the reader buffers of its input.
    #[cfg(test)]
    pub(crate) fn buffer_capacity(&self) -> usize {
        self.input.capacity()
    }

    /// The root file object of the manifest, once [`Reader::next`]
    /// returned it as [`Object::Root`], as unverified as that.
    pub fn root(&self) -> Option<&Unverified<Box<RootObject>>> {
        self.root.as_ref()
    }

    /// The proof that the manifest is verified, once [`Reader::next`]
    /// returned None after the trailer object and the verdicts of the
    /// verifier held, see [`Reader::open_with_verifier`]. It takes the
    /// objects the reader handed out from their [`Unverified`]. As
    /// [`Reader::is_at_end`], it asks: it works after a loop that read to
    /// the end, also on a reader that its caller feeds, and leaves the
    /// verifier in the reader.
    ///
    /// Fails with the error of the kind [`ErrorKind::Ended`] that every
    /// call fails with after an error ended the reading, with one of the
    /// kind [`ErrorKind::NotVerified`] for a reader without a verifier,
    /// which verifies nothing, also where it read the whole manifest, and
    /// with one of the kind [`ErrorKind::InvalidArgument`] for a reader
    /// that didn't read to the end yet.
    pub fn verified(&self) -> Result<ManifestVerified, Error> {
        self.check_ended()?;
        if !self.gate.is_gated() {
            let message = "the reader has no verifier, and verified nothing".to_string();
            return Err(Error::new(ErrorKind::NotVerified, message));
        }
        if !self.at_end {
            let message = "the reader did not read the manifest to its end yet".to_string();
            return Err(Error::new(ErrorKind::InvalidArgument, message));
        }
        Ok(ManifestVerified::new(self.number))
    }

    /// What the manifest is read from. The reader reads ahead of the
    /// objects it returned. It has read the input to its end once it
    /// returned None after the last of them, which it does when it read
    /// the trailer object.
    pub fn get_ref(&self) -> &R {
        self.input.get_ref()
    }

    /// What the manifest is read from, to change it. Reading from it
    /// directly takes bytes away from the reader, which reads ahead of the
    /// objects it returned.
    pub fn get_mut(&mut self) -> &mut R {
        self.input.get_mut()
    }

    /// The tee of the reader, see [`Reader::open_with_tee`], such as to
    /// finish a verifier of the signed part once the reader returned the
    /// first signature object.
    pub fn tee_mut(&mut self) -> &mut T {
        &mut self.tee
    }

    /// What the manifest is read from and the tee of the reader. What the
    /// reader read ahead of the objects it returned is lost, but for a
    /// reader that returned None after the last of them, which read the
    /// input to its end.
    pub fn into_parts(self) -> (R, T) {
        (self.input.into_inner(), self.tee)
    }

    /// The number of the record the object returned last came from. The
    /// record of the root file object is number 0. Records that are empty
    /// do not count.
    pub fn record_number(&self) -> u64 {
        self.decoder.record_number()
    }

    /// Whether the reader read the manifest to its end: true once
    /// [`Reader::next`] returned None after the trailer object, and false
    /// before that and after an error, which ended the reading. A truncated
    /// manifest, as from a download that stopped, has no trailer, so a
    /// reader of it never gets to its end.
    ///
    /// A reader with a verifier returns None only once its verdict held, see
    /// [`Reader::open_with_verifier`], so for it this says that as well.
    ///
    /// [`Reader::next`] returns None in both cases, so a loop that stops at
    /// the first error, or passes over errors, asks this once it is done:
    ///
    /// ```
    /// use uapi16::{Object, Reader};
    ///
    /// // Truncated: the trailer object is missing.
    /// let manifest = concat!(
    ///     "\x1e{\"mediaType\":\"application/vnd.uapi.16.manifest\"}\n",
    ///     "\x1e{\"name\":\"a\",\"size\":3}\n",
    /// );
    /// let mut reader = Reader::open(manifest.as_bytes());
    /// let mut names = Vec::new();
    /// while let Some(Ok(object)) = reader.next() {
    ///     if let Object::File(object) = object {
    ///         names.push(object.unverified().name().to_owned());
    ///     }
    /// }
    /// assert_eq!(names, ["a"]);
    /// assert!(!reader.is_at_end());
    /// ```
    pub fn is_at_end(&self) -> bool {
        self.at_end
    }

    /// Sets how many signature objects the reader takes at most,
    /// [`DEFAULT_MAX_SIGNATURES`] unless set: the reading of one more ends
    /// with an error of the kind [`ErrorKind::TooManySignatures`], whatever
    /// the mechanism of the signature objects. `u64::MAX` takes any number,
    /// and 0 none. A writer writes as many, see
    /// [`Writer::set_max_signatures`].
    ///
    /// Fails with an error of the kind [`ErrorKind::InvalidArgument`] once
    /// [`Reader::next`] was called, also where that read nothing: a reader
    /// is configured before its first read, so that nothing it reads
    /// chooses or relaxes what it checks.
    ///
    /// [`DEFAULT_MAX_SIGNATURES`]: crate::DEFAULT_MAX_SIGNATURES
    /// [`Writer::set_max_signatures`]: crate::Writer::set_max_signatures
    pub fn set_max_signatures(&mut self, max: u64) -> Result<(), Error> {
        self.gate.set_max(max)
    }

    /// Sets how the verdicts of the verifier of the reader count, see
    /// [`Reader::open_with_verifier`]: without
    /// [`VerifyFlags::EVERY_MECHANISM`], one signature object that the
    /// verifier judged [`Verdict::Verified`] is enough. Fails with an error
    /// of the kind [`ErrorKind::InvalidArgument`] once [`Reader::next`] was
    /// called, as [`Reader::set_max_signatures`] does.
    pub fn set_verify_flags(&mut self, flags: VerifyFlags) -> Result<(), Error> {
        self.gate.set_flags(flags)
    }

    /// Fails once the reader read, after which it takes no configuration,
    /// as [`Reader::set_max_signatures`] says. The C API asks it before it
    /// takes a callback for the signed part.
    #[cfg(feature = "capi")]
    pub(crate) fn check_configurable(&self) -> Result<(), Error> {
        self.gate.check_configurable()
    }

    /// Ends the reading with `error`, and returns it: every later call
    /// fails with an error that says what it said, see
    /// [`Reader::check_ended`]. This is the one way the reading ends, for
    /// an error of the input, of the decoder or of the tee, and for one
    /// that the reader makes itself, such as a signature object past
    /// those it takes. None of them is one of the kind
    /// [`WouldBlock`](io::ErrorKind::WouldBlock), after which the reader
    /// reads on, and an error that ends nothing would be taken for one.
    pub(crate) fn fail(&mut self, error: Error) -> Error {
        self.failed = Some(FailedRead::new(&error));
        error
    }

    /// Takes a verifier of the mechanisms `mechanisms` for the C API, which
    /// judges each signature object of them itself, as it consumes it, see
    /// [`Reader::wanted`]: the reader counts the verdicts, and ends the
    /// manifest only where they allow it, as for a verifier of
    /// [`Reader::open_with_verifier`]. A reader takes one verifier, before
    /// its first read.
    #[cfg(feature = "capi")]
    pub(crate) fn set_c_verifier(&mut self, mechanisms: Vec<String>) -> Result<(), Error> {
        self.gate.set_verifier(mechanisms)
    }

    /// Where the mechanism of `signature`, which the reader handed out, is
    /// among those of its verifier, where the verdict on it can still
    /// change the end. None for one of another mechanism, and for one that
    /// is to reach no verifier any more.
    #[cfg(feature = "capi")]
    pub(crate) fn wanted(&self, signature: &SignatureObject) -> Option<usize> {
        self.gate.mechanism(signature).filter(|&at| self.gate.wants(at))
    }

    /// Counts the verdict `verdict` on a signature object of the mechanism
    /// `at` of the verifier, see [`Reader::wanted`].
    #[cfg(feature = "capi")]
    pub(crate) fn count_verdict(&mut self, at: usize, verdict: &Verdict) {
        self.gate.count_verdict(at, verdict);
    }

    /// Whether an error ended the reading, after which [`Reader::next`]
    /// returns nothing more.
    #[cfg(feature = "capi")]
    pub(crate) fn has_failed(&self) -> bool {
        self.failed.is_some()
    }

    /// Fails where an error ended the reading, with the error that every
    /// call fails with then, which says what that error said, about its
    /// record and its file. The C API asks it on a reader that a read
    /// ended.
    pub(crate) fn check_ended(&self) -> Result<(), Error> {
        match &self.failed {
            Some(failed) => Err(failed.error()),
            None => Ok(()),
        }
    }

    /// Feeds the decoder `bytes` past the input, as [`Reader::feed`] does,
    /// and returns how many it took. Its input holds nothing for the decoder
    /// meanwhile, which a [`Fed`] does.
    fn feed_decoder(&mut self, bytes: &[u8]) -> usize {
        debug_assert!(self.input.buffer().is_empty());
        self.decoder.feed(bytes)
    }

    /// What [`Reader::feed`] does for a reader of the C API, whose input is
    /// one of several kinds: that of a [`Fed`] among them, which the C API
    /// makes sure of.
    #[cfg(feature = "capi")]
    pub(crate) fn feed_input(&mut self, bytes: &[u8]) -> usize {
        self.feed_decoder(bytes)
    }

    /// Feeds the decoder until it takes a step other than [`Step::Input`].
    /// An error of the decoder ends the reading, one of the tee as well,
    /// and so does one of the input, see [`Reader::fill`].
    fn pull(&mut self) -> Result<Step, Error> {
        loop {
            match self.decoder.process(&mut self.tee) {
                Ok(Step::Input) => self.fill()?,
                Ok(step) => return Ok(step),
                Err(e) => return Err(self.fail(e)),
            }
        }
    }

    /// Feeds the decoder what the input has next, or tells it that the
    /// input ended. An error of the input is one about the record being
    /// read. It ends the reading, but for one of the kind
    /// [`WouldBlock`](io::ErrorKind::WouldBlock): the input has nothing
    /// right now, and the decoder reads on from where it was.
    fn fill(&mut self) -> Result<(), Error> {
        let input = loop {
            match self.input.fill_buf() {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                result => break result,
            }
        };
        let input = match input {
            Ok(input) => input,
            Err(e) => {
                let would_block = e.kind() == io::ErrorKind::WouldBlock;
                let e = self.decoder.input_error(e);
                return Err(match would_block {
                    true => e,
                    false => self.fail(e),
                });
            }
        };
        if input.is_empty() {
            self.decoder.feed_end();
        } else {
            let taken = self.decoder.feed(input);
            self.input.consume(taken);
        }
        Ok(())
    }
}

impl<R: Read, T: Write> Iterator for Reader<R, T> {
    type Item = Result<Object, Error>;

    /// Reads the next object of the manifest. Returns None after the trailer
    /// object, and also once an error ended the reading, after which it
    /// returns nothing more. A loop that stops at the first error can't
    /// tell a manifest that it read to its end from one that is truncated
    /// or broken by what this returns: [`Reader::is_at_end`] says it.
    fn next(&mut self) -> Option<Result<Object, Error>> {
        self.gate.start_reading();
        if self.failed.is_some() {
            return None;
        }
        // A verifier the reader can't take ends the reading, as C refuses
        // it when it is set.
        if let Some(refused) = self.refused.take() {
            return Some(Err(self.fail(refused)));
        }
        match self.pull() {
            Ok(Step::Root(root)) => {
                self.root = Some(Unverified::new(root.clone(), self.number));
                Some(Ok(Object::Root(Unverified::new(root, self.number))))
            }
            Ok(Step::File(object)) => Some(Ok(Object::File(Unverified::new(object, self.number)))),
            Ok(Step::Signature(signature)) => match self.judged(&signature) {
                Ok(()) => Some(Ok(Object::Signature(signature))),
                Err(e) => Some(Err(self.fail(e))),
            },
            // The verdicts are in: every signature object was handed out.
            Ok(Step::End) => match self.gate.end(self.decoder.trailer_record_number()) {
                Ok(()) => {
                    self.at_end = true;
                    None
                }
                Err(e) => Some(Err(self.fail(e))),
            },
            Ok(Step::Input) => unreachable!("pull() feeds the decoder what it asks for"),
            Err(e) => Some(Err(e)),
        }
    }
}

impl<R: Read, T: Write> Reader<R, T> {
    /// Counts the signature object `signature`, which the reader is to hand
    /// out, before anything else sees it, and has the verifier judge it
    /// where it is of one of its mechanisms and its verdict can still
    /// change the end. Fails for one past the most the reader takes, and
    /// where the verifier fails, which ends the reading.
    fn judged(&mut self, signature: &SignatureObject) -> Result<(), Error> {
        let record = self.decoder.record_number();
        let Some(at) = self.gate.count_signature(signature, record)? else {
            return Ok(());
        };
        if let Some(judge) = self.judge.filter(|_| self.gate.wants(at)) {
            let verdict = judge(&mut self.tee, signature).map_err(|e| Error::verifier(e).in_record(record))?;
            self.gate.count_verdict(at, &verdict);
        }
        Ok(())
    }
}

impl<R: Read, T: Write> FusedIterator for Reader<R, T> {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ManifestProblem;
    use crate::testing::{
        manifest, read_whole, read_whole_from, sequence, unordered_root, with_root, FullTee, Whole, PIECES, ROOT,
        SIGNATURE, TRAILER,
    };
    use crate::{Name, RECORD_SEPARATOR};

    #[test]
    fn the_reader_as_an_iterator() {
        let bytes = sequence(&[
            ROOT,
            " ",
            r#"{"name":"a","size":0}"#,
            "\n\n",
            r#"{"mediaType":"application/x-other"}"#,
            r#"{"name":"b","type":"dir"}"#,
            SIGNATURE,
            TRAILER,
        ]);
        let mut reader = Reader::open_with_tee(&bytes[..], Vec::new());
        // Nothing is read before the first call, which returns the root.
        assert_eq!(reader.root(), None);
        assert!(reader.tee_mut().is_empty());
        assert!(matches!(reader.next(), Some(Ok(Object::Root(root))) if **root.unverified() == unordered_root()));
        assert_eq!(reader.root().map(|root| &**root.unverified()), Some(&unordered_root()));
        assert_eq!(reader.record_number(), 0);
        assert_eq!(*reader.tee_mut(), sequence(&[ROOT]));
        // Records of whitespace do not count, objects that are passed over
        // do.
        assert!(matches!(reader.next(), Some(Ok(Object::File(object))) if object.unverified().name() == "a"));
        assert_eq!(reader.record_number(), 1);
        assert!(matches!(reader.next(), Some(Ok(Object::File(object))) if object.unverified().name() == "b"));
        assert_eq!(reader.record_number(), 3);
        assert!(matches!(reader.next(), Some(Ok(Object::Signature(signature))) if signature.mechanism == "pkcs7"));
        assert_eq!(reader.record_number(), 4);
        assert!(reader.next().is_none());
        assert!(reader.next().is_none());
        assert_eq!(reader.record_number(), 4);
        // The input is read to its end once None was returned.
        assert!(reader.get_ref().is_empty());
        // What is signed ends in front of the first signature object.
        let signed = sequence(&[
            ROOT,
            " ",
            r#"{"name":"a","size":0}"#,
            "\n\n",
            r#"{"mediaType":"application/x-other"}"#,
            r#"{"name":"b","type":"dir"}"#,
        ]);
        let (_, teed) = reader.into_parts();
        assert_eq!(teed, signed);
        assert_eq!(
            &bytes[signed.len()..][..1 + SIGNATURE.len()],
            [&[RECORD_SEPARATOR][..], SIGNATURE.as_bytes()].concat()
        );
        // After an error there is nothing more.
        let bytes = manifest(&[r#"{"name":"a"}"#, r#"{"name":"b","size":"x"}"#, r#"{"name":"c"}"#]);
        let mut reader = with_root(&bytes[..]).unwrap();
        assert!(matches!(reader.next(), Some(Ok(_))));
        let e = reader.next().unwrap().unwrap_err();
        assert_eq!((e.record_number(), e.name()), (Some(2), Some("b")));
        assert!(reader.next().is_none());
        assert!(reader.next().is_none());
    }

    /// A reader is at the end once it returned None after the trailer, and
    /// only then. It returns None after an error as well, so a loop that
    /// stops at the first error, or passes over errors, ends the same way
    /// for a manifest that it read to its end, one that is truncated and
    /// one that is broken: is_at_end() tells them apart. A fed reader is at
    /// the end once its input ended right behind the trailer.
    #[test]
    fn reads_to_the_end() {
        let all = manifest(&[r#"{"name":"a"}"#, r#"{"name":"b"}"#, r#"{"name":"c"}"#]);
        // Cut inside the record of c: the trailer is missing.
        let at = all.windows(3).position(|window| window == br#""c""#).unwrap();
        let cut = &all[..at];
        let broken = manifest(&[r#"{"name":"a"}"#, r#"{"name":"b"}"#, r#"{"name":"c","size":"x"}"#]);
        // The names of the file objects that come before the first error.
        let names = |reader: &mut Reader<&[u8]>| -> Vec<String> {
            let mut names = Vec::new();
            while let Some(Ok(object)) = reader.next() {
                if let Object::File(object) = object {
                    names.push(object.unverified().name().to_string());
                }
                assert!(!reader.is_at_end());
            }
            names
        };
        for (bytes, read, whole) in [
            (&all[..], vec!["a", "b", "c"], true),
            (cut, vec!["a", "b"], false),
            (&broken[..], vec!["a", "b"], false),
        ] {
            let mut reader = Reader::open(bytes);
            assert!(!reader.is_at_end());
            assert_eq!(names(&mut reader), read);
            assert_eq!(reader.is_at_end(), whole);
            assert!(reader.next().is_none());
            assert_eq!(reader.is_at_end(), whole);
            // The same where the loop passes over errors.
            let mut reader = Reader::open(bytes);
            assert_eq!(reader.by_ref().flatten().count(), read.len() + 1);
            assert_eq!(reader.is_at_end(), whole);
            // A fed reader of the same bytes.
            let mut reader = Reader::new();
            let mut rest = bytes;
            loop {
                match reader.next() {
                    Some(Ok(_)) => {}
                    Some(Err(e)) if e.io_error().map(io::Error::kind) == Some(io::ErrorKind::WouldBlock) => {
                        assert!(!reader.is_at_end());
                        if rest.is_empty() {
                            reader.feed_end();
                        } else {
                            let taken = reader.feed(rest).unwrap();
                            rest = &rest[taken..];
                        }
                    }
                    Some(Err(_)) | None => break,
                }
            }
            assert_eq!(reader.is_at_end(), whole);
        }
    }

    /// What a reader fed `bytes` in pieces of `piece` bytes hands its tee,
    /// and whether it read the manifest to its end without an error.
    fn fed_in_pieces(bytes: &[u8], piece: usize) -> (Vec<u8>, bool) {
        let mut reader = Reader::new_with_tee(Vec::new());
        let mut rest = bytes;
        loop {
            match reader.next() {
                Some(Ok(_)) => {}
                Some(Err(e)) if e.io_error().map(io::Error::kind) == Some(io::ErrorKind::WouldBlock) => {
                    if rest.is_empty() {
                        reader.feed_end();
                    } else {
                        let taken = reader.feed(&rest[..piece.min(rest.len())]).unwrap();
                        rest = &rest[taken..];
                    }
                }
                Some(Err(_)) | None => break,
            }
        }
        let at_end = reader.is_at_end();
        (reader.into_parts().1, at_end)
    }

    /// A record of nothing but whitespace, or of nothing at all, right in
    /// front of the first signature object is in the signed part, as the
    /// specification has it: all the bytes up to the record separator of
    /// that object. So the tee has it, from a reader of all of the
    /// manifest and from one that is fed it in pieces of any size, as it
    /// has such a record in front of the trailer of a manifest that is not
    /// signed. That is a record separator followed by a newline or by other
    /// whitespace, and a record separator right in front of another one.
    /// systemd leaves such a record in front of the first signature object
    /// out of what it verifies.
    #[test]
    fn blank_records_in_front_of_the_first_signature() {
        let head = sequence(&[ROOT, r#"{"name":"a"}"#]);
        for blank in [&b"\x1e\n"[..], b"\x1e \n", b"\x1e \t\r\n", b"\x1e"] {
            let signed = [&head[..], blank].concat();
            for (behind, objects) in [(sequence(&[SIGNATURE, TRAILER]), 3), (sequence(&[TRAILER]), 2)] {
                let bytes = [&signed[..], &behind].concat();
                let mut reader = Reader::open_with_tee(&bytes[..], Vec::new());
                let read = reader.by_ref().collect::<Result<Vec<Object>, Error>>().unwrap();
                assert!(read.len() == objects && reader.is_at_end(), "{:?}", blank);
                assert_eq!(reader.into_parts().1, signed, "{:?}", blank);
                for piece in 1..=bytes.len() {
                    assert_eq!(
                        fed_in_pieces(&bytes, piece),
                        (signed.clone(), true),
                        "{:?} {}",
                        blank,
                        piece
                    );
                }
            }
        }
    }

    /// Hands out the bytes of a manifest a few at a time, and says now
    /// and then that a signal interrupted the read.
    #[derive(Debug)]
    struct Trickle<'a> {
        bytes: &'a [u8],
        step: usize,
        calls: usize,
    }

    impl Read for Trickle<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.calls += 1;
            if self.calls % 3 == 0 {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let n = self.step.min(buf.len()).min(self.bytes.len());
            buf[..n].copy_from_slice(&self.bytes[..n]);
            self.bytes = &self.bytes[n..];
            Ok(n)
        }
    }

    #[test]
    fn input_in_pieces() {
        let long = format!(r#"{{"name":"long","size":0,"pad":"{}"}}"#, "p".repeat(3 * READ_SIZE));
        let bytes = manifest(&[r#"{"name":"a","size":0}"#, &long, r#"{"name":"é","type":"dir"}"#]);
        let whole = read_whole(&bytes).unwrap();
        assert_eq!(whole.objects.len(), 3);
        assert_eq!(whole.objects[2].name(), Name::new("\u{e9}").unwrap());
        // The pieces end anywhere: inside a record, inside a character,
        // right in front of a separator.
        for step in PIECES {
            let trickle = Trickle {
                bytes: &bytes,
                step,
                calls: 0,
            };
            assert_eq!(read_whole_from(trickle).unwrap(), whole, "{} at a time", step);
        }
        // A NUL byte spoils the record it is in and none before it, and
        // where the signed part ends does not depend on the pieces.
        let mut bytes = sequence(&[ROOT, r#"{"name":"a"}"#, &long, r#"{"name":"b"}"#, SIGNATURE, SIGNATURE]);
        let signed = bytes.len() - 2 * (SIGNATURE.len() + 2);
        bytes.push(RECORD_SEPARATOR);
        bytes.extend(b"{\"mediaType\":\"application/x-other\0\"}\n");
        bytes.extend(sequence(&[TRAILER]));
        for step in [1, 7, READ_SIZE, 5 * READ_SIZE] {
            let trickle = Trickle {
                bytes: &bytes,
                step,
                calls: 0,
            };
            let mut reader = Reader::open_with_tee(trickle, Vec::new());
            assert!(matches!(reader.next(), Some(Ok(Object::Root(_)))));
            for name in ["a", "long", "b"] {
                assert!(matches!(reader.next(), Some(Ok(Object::File(object))) if object.unverified().name() == name));
            }
            for _ in 0..2 {
                assert!(matches!(reader.next(), Some(Ok(Object::Signature(_)))));
                assert_eq!(*reader.tee_mut(), bytes[..signed], "{} at a time", step);
            }
            let e = reader.next().unwrap().unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Manifest(ManifestProblem::NulByte));
            assert_eq!(e.record_number(), Some(6));
            assert!(reader.next().is_none());
        }
    }

    /// Fails every read.
    #[derive(Debug)]
    struct FaultyInput;

    impl Read for FaultyInput {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::from_raw_os_error(libc::EIO))
        }
    }

    #[test]
    fn a_read_that_fails() {
        let mut reader = Reader::open(FaultyInput);
        let e = reader.next().unwrap().unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Io);
        assert_eq!(e.io_error().and_then(io::Error::raw_os_error), Some(libc::EIO));
        assert!(reader.next().is_none());
        // Later on too. A record ends where the next one starts, so the
        // first one is read whole when the second one begins.
        let bytes = sequence(&[ROOT, r#"{"name":"a"}"#]);
        let mut reader = with_root(bytes.chain(FaultyInput)).unwrap();
        let e = reader.next().unwrap().unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Io);
        assert!(reader.next().is_none());
    }

    /// Hands out the bytes of a manifest `step` at a time. With `blocking`
    /// it says before every piece that it has nothing yet, as a pipe that
    /// does not block does while its writer is slow.
    #[derive(Debug)]
    struct Hiccups<'a> {
        bytes: &'a [u8],
        step: usize,
        blocking: bool,
        /// Whether it said so before the next piece.
        blocked: bool,
    }

    impl Read for Hiccups<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.blocking && !self.blocked {
                self.blocked = true;
                return Err(io::ErrorKind::WouldBlock.into());
            }
            self.blocked = false;
            let n = self.step.min(buf.len()).min(self.bytes.len());
            buf[..n].copy_from_slice(&self.bytes[..n]);
            self.bytes = &self.bytes[n..];
            Ok(n)
        }
    }

    #[test]
    fn reading_on_after_would_block() {
        let long = format!(r#"{{"name":"long","size":0,"pad":"{}"}}"#, "p".repeat(3 * READ_SIZE));
        let bytes = sequence(&[
            ROOT,
            r#"{"name":"a","size":0}"#,
            &long,
            r#"{"name":"é","type":"dir"}"#,
            SIGNATURE,
            TRAILER,
        ]);
        let whole = read_whole(&bytes).unwrap();
        // The number of the record of every object, and how much of the
        // signed part its tee had after it, as a reader says that never sees
        // a WouldBlock.
        let mut unblocked = Vec::new();
        let mut reader = Reader::open_with_tee(&bytes[..], Vec::new());
        while let Some(object) = reader.next() {
            object.unwrap();
            unblocked.push((reader.record_number(), reader.tee_mut().len()));
        }
        let would_block = |e: &Error| e.io_error().map(io::Error::kind) == Some(io::ErrorKind::WouldBlock);
        for step in [1, 7, 4096, READ_SIZE + 1] {
            // The input has nothing every other time it is read, from its
            // first byte on and in the middle of records as well.
            let hiccups = Hiccups {
                bytes: &bytes,
                step,
                blocking: true,
                blocked: false,
            };
            let mut reader = Reader::open_with_tee(hiccups, Vec::new());
            let mut read = Whole {
                root: RootObject::default(),
                objects: Vec::new(),
                signatures: Vec::new(),
            };
            let mut blocked = 0;
            let mut numbers = Vec::new();
            // What the reader said after the last object, and the number of
            // the record it reads next. The tee gets no piece twice, and none
            // of a record that is not read whole.
            let mut last = (reader.record_number(), reader.tee_mut().len());
            let mut next = 0;
            while let Some(object) = reader.next() {
                let now = (reader.record_number(), reader.tee_mut().len());
                match object {
                    Ok(Object::Root(root)) => read.root = *root.into_value(),
                    Ok(Object::File(object)) => read.objects.push(*object.into_value()),
                    Ok(Object::Signature(signature)) => read.signatures.push(signature),
                    // The error is about the record being read, and the
                    // reader says what it said before it.
                    Err(e) if would_block(&e) => {
                        assert_eq!(e.record_number(), Some(next), "{} at a time", step);
                        assert_eq!(now, last, "{} at a time", step);
                        blocked += 1;
                        continue;
                    }
                    Err(e) => panic!("{} at a time: {}", step, e),
                }
                numbers.push(now);
                last = now;
                next = now.0 + 1;
            }
            assert_eq!(read, whole, "{} at a time", step);
            assert_eq!(numbers, unblocked, "{} at a time", step);
            assert!(blocked > 0, "{} at a time", step);
            assert!(reader.next().is_none());
            let signed = bytes.len() - sequence(&[SIGNATURE, TRAILER]).len();
            assert_eq!(reader.into_parts().1, bytes[..signed], "{} at a time", step);
        }
    }

    /// Feeds `reader` the bytes `bytes`, `size` at a time, and reads what it
    /// was fed after each piece, up to where it needs more. Returns what it
    /// read, until the reader returned None or an error other than
    /// WouldBlock, which ends the reading.
    fn feed_in_pieces<T: Write>(
        reader: &mut Reader<Fed, T>,
        bytes: &[u8],
        size: usize,
    ) -> (Vec<Object>, Option<Error>) {
        let would_block = |e: &Error| e.io_error().map(io::Error::kind) == Some(io::ErrorKind::WouldBlock);
        let mut objects = Vec::new();
        for mut piece in bytes.chunks(size) {
            while !piece.is_empty() {
                let taken = reader.feed(piece).unwrap();
                // A piece goes up to the end of a record at most.
                assert!(taken <= piece.len());
                piece = &piece[taken..];
                loop {
                    match reader.next() {
                        Some(Ok(object)) => objects.push(object),
                        Some(Err(e)) if would_block(&e) => break,
                        Some(Err(e)) => return (objects, Some(e)),
                        None => return (objects, None),
                    }
                }
                // Now that the reader needs more, it takes some again, also
                // where what it took ended a record.
                if !piece.is_empty() {
                    assert_ne!(reader.feed(&piece[..1]).unwrap(), 0, "{} at a time", size);
                    piece = &piece[1..];
                }
            }
        }
        reader.feed_end();
        for object in reader.by_ref() {
            match object {
                Ok(object) => objects.push(object),
                Err(e) => return (objects, Some(e)),
            }
        }
        (objects, None)
    }

    /// A reader that its caller feeds reads what it is fed as any reader
    /// does, in pieces of any size, and hands the signed part to its tee.
    /// It takes bytes up to the end of the record it reads, and none after
    /// that until it needs more. It ends the manifest only after its input
    /// ended, and takes nothing after that. A manifest whose input ends
    /// inside a record is truncated, and nothing may follow its trailer.
    /// A reader whose read failed takes nothing more either, and says what
    /// the read failed with, about its record and its file.
    #[test]
    fn fed_readers() {
        assert_eq!(Reader::new().buffer_capacity(), 0);
        assert_eq!(Reader::open(&b""[..]).buffer_capacity(), READ_SIZE);
        let long = format!(r#"{{"name":"long","size":0,"pad":"{}"}}"#, "p".repeat(3 * READ_SIZE));
        let signed = sequence(&[
            ROOT,
            " ",
            r#"{"name":"a","size":0}"#,
            &long,
            r#"{"name":"b","type":"dir"}"#,
        ]);
        let bytes = [&signed[..], &sequence(&[SIGNATURE, TRAILER])].concat();
        let whole = read_whole(&bytes).unwrap();
        for size in PIECES.into_iter().chain([bytes.len()]) {
            let mut reader = Reader::new_with_tee(Vec::new());
            let (objects, e) = feed_in_pieces(&mut reader, &bytes, size);
            assert!(e.is_none(), "{} at a time: {:?}", size, e);
            assert!(matches!(&objects[0], Object::Root(root) if **root.unverified() == whole.root));
            assert_eq!(objects.len(), 1 + whole.objects.len() + whole.signatures.len());
            assert_eq!(*reader.tee_mut(), signed, "{} at a time", size);
            // It takes nothing more.
            let e = reader.feed(b"\x1e").unwrap_err();
            assert_eq!(e.kind(), ErrorKind::InvalidArgument);
        }

        // What it takes of a record ends with the record, and it takes none
        // until it needs more.
        let mut reader = Reader::new();
        let root = sequence(&[ROOT]);
        assert_eq!(reader.feed(&bytes).unwrap(), 1);
        assert_eq!(reader.feed(&bytes[1..]).unwrap(), 0);
        let e = reader.next().unwrap().unwrap_err();
        assert_eq!(e.io_error().map(io::Error::kind), Some(io::ErrorKind::WouldBlock));
        assert_eq!(reader.feed(&bytes[1..]).unwrap(), root.len());
        assert!(matches!(reader.next(), Some(Ok(Object::Root(_)))));
        // The end of the manifest comes once the input ended.
        let mut reader = Reader::new();
        let manifest = manifest(&[]);
        let (objects, e) = feed_in_pieces(&mut reader, &manifest, manifest.len());
        assert!(e.is_none() && objects.len() == 1);

        // An input that ends inside a record, one that ends before the
        // trailer, which the reader finds once the input ended, and one with
        // more behind the trailer, which it finds while it is fed.
        for (bytes, problem, ended) in [
            (&bytes[..bytes.len() - 3], ManifestProblem::NotJson, true),
            (&bytes[..signed.len()], ManifestProblem::NoTrailer, true),
            (
                &[&bytes[..], &b"\x1e"[..]].concat()[..],
                ManifestProblem::DataAfterTrailer,
                false,
            ),
        ] {
            let mut reader = Reader::new();
            let (_, e) = feed_in_pieces(&mut reader, bytes, 7);
            assert_eq!(e.unwrap().kind(), ErrorKind::Manifest(problem));
            assert!(reader.next().is_none());
            // It takes nothing more, for the end of its input or else for
            // the error, which it names.
            let e = reader.feed(b"x").unwrap_err();
            if ended {
                assert_eq!(e.kind(), ErrorKind::InvalidArgument);
            } else {
                assert_eq!((e.kind(), e.record_number()), (ErrorKind::Ended, Some(6)));
                assert_eq!(
                    e.to_string(),
                    "manifest record 6: an earlier read failed: data follows the trailer object"
                );
            }
        }
        // The error of a file object names it, and so does every call that
        // fails after it.
        let mut reader = Reader::new();
        let unlisted = sequence(&[ROOT, r#"{"name":"a","mTimeNSec":1}"#, TRAILER]);
        let (_, e) = feed_in_pieces(&mut reader, &unlisted, 7);
        assert_eq!(e.unwrap().kind(), ErrorKind::Manifest(ManifestProblem::UnlistedFeature));
        for _ in 0..2 {
            let e = reader.feed(b"x").unwrap_err();
            assert_eq!(
                (e.kind(), e.record_number(), e.name()),
                (ErrorKind::Ended, Some(1), Some("a"))
            );
            assert_eq!(
                e.to_string(),
                concat!(
                    "manifest record 1 (a): an earlier read failed: 'mTimeNSec' is a field of the feature ",
                    "'mtime', which the manifest does not record"
                )
            );
        }
        assert!(reader.next().is_none());
    }

    /// A manifest with `signatures` signature objects of the mechanisms
    /// `mechanisms`, in turn, behind a file object.
    fn signed_many(signatures: usize, mechanisms: &[&str]) -> Vec<u8> {
        let records: Vec<String> = (0..signatures)
            .map(|i| {
                let mechanism = mechanisms[i % mechanisms.len()];
                format!(
                    r#"{{"mediaType":"application/vnd.uapi.16.signature","mechanism":"{}"}}"#,
                    mechanism
                )
            })
            .collect();
        let mut all = vec![ROOT, r#"{"name":"a"}"#];
        all.extend(records.iter().map(String::as_str));
        all.push(TRAILER);
        sequence(&all)
    }

    /// What a reader with the most signature objects `max` makes of
    /// `bytes`: how many signature objects it returned, and the error that
    /// ended the reading, if one did.
    fn signatures_read(bytes: &[u8], max: Option<u64>) -> (usize, Option<Error>) {
        let mut reader = Reader::open(bytes);
        if let Some(max) = max {
            reader.set_max_signatures(max).unwrap();
        }
        let mut read = 0;
        for object in &mut reader {
            match object {
                Ok(Object::Signature(_)) => read += 1,
                Ok(_) => {}
                Err(e) => {
                    assert!(reader.next().is_none() && !reader.is_at_end());
                    return (read, Some(e));
                }
            }
        }
        assert!(reader.is_at_end());
        (read, None)
    }

    /// A reader takes 16 signature objects unless it is told otherwise, of
    /// any mechanism, also of one that the specification doesn't have. The
    /// read of one more ends the reading, with an error about its record,
    /// and the reader is not at the end. 0 takes none, and u64::MAX any
    /// number.
    #[test]
    fn signature_objects_past_the_most() {
        let mechanisms = ["pkcs7", "openpgp", "x-other"];
        let (read, e) = signatures_read(&signed_many(16, &mechanisms), None);
        assert!(read == 16 && e.is_none(), "{:?}", e);
        let (read, e) = signatures_read(&signed_many(17, &mechanisms), None);
        let e = e.unwrap();
        assert_eq!(read, 16);
        // The root is record 0 and the file object record 1.
        assert_eq!((e.kind(), e.record_number()), (ErrorKind::TooManySignatures, Some(18)));
        assert_eq!(
            e.to_string(),
            "manifest record 18: the reader takes no more signature objects than 16"
        );
        for (max, signatures, read) in [(1, 1, 1), (1, 2, 1), (0, 1, 0), (0, 0, 0), (u64::MAX, 40, 40)] {
            let (got, e) = signatures_read(&signed_many(signatures, &mechanisms), Some(max));
            assert_eq!(got, read, "{} {}", max, signatures);
            assert_eq!(
                e.map(|e| e.kind()),
                (signatures > read).then_some(ErrorKind::TooManySignatures),
                "{} {}",
                max,
                signatures
            );
        }
        // A fed reader that read one more takes nothing more, and says why.
        let bytes = signed_many(2, &mechanisms);
        let mut reader = Reader::new();
        reader.set_max_signatures(1).unwrap();
        let (objects, e) = feed_in_pieces(&mut reader, &bytes, 7);
        assert_eq!((objects.len(), e.unwrap().kind()), (3, ErrorKind::TooManySignatures));
        let e = reader.feed(b"x").unwrap_err();
        assert_eq!((e.kind(), e.record_number()), (ErrorKind::Ended, Some(3)));
    }

    /// A reader is configured before its first read: once Reader::next was
    /// called, whatever it returned, the most signature objects stays as it
    /// was. Feeding a reader reads nothing.
    #[test]
    fn configured_before_the_first_read() {
        let bytes = signed_many(2, &["pkcs7"]);
        let mut reader = Reader::open(&bytes[..]);
        reader.set_max_signatures(3).unwrap();
        reader.set_max_signatures(1).unwrap();
        assert!(matches!(reader.next(), Some(Ok(Object::Root(_)))));
        let e = reader.set_max_signatures(2).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidArgument);
        assert_eq!(
            e.to_string(),
            "the reader read, and is configured before its first read"
        );
        let e = reader.find_map(Result::err).unwrap();
        assert_eq!(e.kind(), ErrorKind::TooManySignatures);
        // A fed reader's first read finds nothing to read, and the reader
        // is configured all the same.
        let mut reader = Reader::new();
        assert_eq!(reader.feed(&bytes[..1]).unwrap(), 1);
        reader.set_max_signatures(1).unwrap();
        let e = reader.next().unwrap().unwrap_err();
        assert_eq!(e.io_error().map(io::Error::kind), Some(io::ErrorKind::WouldBlock));
        assert_eq!(
            reader.set_max_signatures(2).unwrap_err().kind(),
            ErrorKind::InvalidArgument
        );
        // So is one that failed in its first read.
        let mut reader = Reader::open(&b"x"[..]);
        assert!(reader.next().unwrap().is_err());
        assert_eq!(
            reader.set_max_signatures(2).unwrap_err().kind(),
            ErrorKind::InvalidArgument
        );
    }

    /// A tee that fails ends the reader where it failed: at the root, at a
    /// file object or at the last record of the signed part. The reader
    /// returns its error, and then nothing more, also where the tee would
    /// block: that is not the reader's input, which lost nothing. So no
    /// caller takes the end of the reader for the end of the manifest.
    #[test]
    fn a_tee_that_fails_ends_the_reader() {
        let bytes = manifest(&[r#"{"name":"a"}"#, r#"{"name":"b"}"#]);
        let root = sequence(&[ROOT]).len();
        let record = sequence(&[r#"{"name":"a"}"#]).len();
        for (room, failed_at) in [(0, 0), (root, 1), (root + record, 2)] {
            for kind in [io::ErrorKind::Other, io::ErrorKind::WouldBlock] {
                let mut reader = Reader::open_with_tee(&bytes[..], FullTee { room, kind });
                let mut read = 0;
                let e = loop {
                    match reader.next() {
                        Some(Ok(_)) => read += 1,
                        Some(Err(e)) => break e,
                        None => panic!("{} {:?}: the reader ended", room, kind),
                    }
                };
                assert_eq!(read, failed_at, "{} {:?}", room, kind);
                assert_eq!(e.kind(), ErrorKind::Callback, "{} {:?}", room, kind);
                assert_eq!(e.record_number(), Some(failed_at), "{} {:?}", room, kind);
                let cause = e.io_error().unwrap();
                assert_eq!(cause.kind(), io::ErrorKind::Other, "{} {:?}", room, kind);
                assert!(reader.next().is_none());
                assert!(reader.next().is_none());
            }
        }
    }
}
