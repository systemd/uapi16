// SPDX-License-Identifier: LGPL-2.1-or-later
//! Reading a manifest from a [`Read`] and writing one to a [`Write`]: a
//! [`Reader`] feeds a [`Decoder`], and a [`Writer`] writes out what an
//! [`Encoder`] puts together.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::iter::FusedIterator;

use rustix::io::Errno;

use crate::decode::ROOT_RECORD;
use crate::error::{Error, ErrorKind};
use crate::object::{FileObject, RootObject, SignatureObject};
use crate::reader::{Decoder, Object, Step};
use crate::writer::Encoder;

/// How much is read from the input at a time.
pub(crate) const READ_SIZE: usize = 64 * 1024;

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
/// object of its directory, then signature objects, then the trailer, and
/// nothing behind it. A file object has no field of a feature the manifest
/// does not record, and the reader fills in what the features say about
/// the fields it does not have, see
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
/// Once the reader returned an error it returns nothing more. An error of
/// the kind [`WouldBlock`](io::ErrorKind::WouldBlock) from the input is
/// the exception: the reader lost nothing, and reads on when it is asked
/// again. That holds from the first byte of the manifest on, so a reader
/// reads an input that does not block, such as a pipe of an event loop,
/// as far as it has come.
///
/// A manifest comes from outside and may be anything. No record is larger
/// than [`MAX_RECORD_SIZE`] with its record separator, and reading takes
/// time in proportion to the size of the input.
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
/// for object in Reader::open(manifest.as_bytes()) {
///     match object? {
///         Object::Root(root) => assert_eq!(root.order(), None),
///         Object::File(object) => names.push(object.into_name()),
///         _ => {}
///     }
/// }
/// assert_eq!(names, ["a", "b"]);
/// # Ok::<(), uapi16::Error>(())
/// ```
///
/// [`MAX_RECORD_SIZE`]: crate::MAX_RECORD_SIZE
#[derive(Debug)]
pub struct Reader<R, T = io::Sink> {
    input: BufReader<R>,
    decoder: Decoder,
    /// The root file object, once the reader read it.
    root: Option<RootObject>,
    /// Whether an error ended the reading: every error but one of the
    /// kind WouldBlock of the input, which ends nothing.
    failed: bool,
    /// What the signed part of the manifest goes to, see
    /// [`Reader::open_with_tee`].
    tee: T,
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
    ///                 Ok(Object::File(file)) => names.push(file.into_name()),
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
    /// [`Reader::feed_end`], and with one of the kind [`ErrorKind::Io`] of
    /// ESTALE where an error ended the reading.
    ///
    /// [`MAX_RECORD_SIZE`]: crate::MAX_RECORD_SIZE
    pub fn feed(&mut self, bytes: &[u8]) -> Result<usize, Error> {
        if self.input.get_ref().ended {
            let message = "the input of the reader ended, and it takes nothing more".to_string();
            return Err(Error::new(ErrorKind::InvalidArgument, message));
        }
        if self.failed {
            let message = "an error ended the reading, and the reader takes nothing more".to_string();
            return Err(Error::new(ErrorKind::Io, message).caused_by(io::Error::from(Errno::STALE)));
        }
        Ok(self.feed_decoder(bytes))
    }

    /// Says that the input ended: the reader reads what it has to its end,
    /// and takes nothing more. A record that is cut there is one of a
    /// manifest that is not complete.
    pub fn feed_end(&mut self) {
        self.input.get_mut().ended = true;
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
    /// it. So a caller that verifies a signature hashes what its tee gets,
    /// and checks the signature objects against that hash. What the objects
    /// say counts only once the signature checked out and the reader
    /// returned None: the reader can still refuse the manifest after the
    /// first signature object, such as for a trailer that is none. A
    /// manifest that ends without a signature object is not signed.
    ///
    /// A tee that fails fails the call of [`Reader::next`] that handed it
    /// the piece, with an error of the kind [`ErrorKind::Callback`], and
    /// ends the reading. A tee that would block ends it as well, unlike an
    /// input that would block: [`Error::io_error`] of the error is one of
    /// the kind Other then, which has the error of the tee as its source.
    ///
    /// ```
    /// use uapi16::{Object, Reader, Sha256, Sha256Context};
    ///
    /// let signed = concat!(
    ///     "\x1e{\"mediaType\":\"application/vnd.uapi.16.manifest\"}\n",
    ///     "\x1e{\"name\":\"a\",\"size\":3}\n",
    /// );
    /// let manifest = format!(
    ///     "{}{}{}",
    ///     signed,
    ///     "\x1e{\"mediaType\":\"application/vnd.uapi.16.signature\",\"mechanism\":\"pkcs7\",\"data\":\"AAAA\"}\n",
    ///     "\x1e{\"mediaType\":\"application/vnd.uapi.16.trailer\"}\n",
    /// );
    /// let mut reader = Reader::open_with_tee(manifest.as_bytes(), Sha256Context::new());
    /// let mut signatures = Vec::new();
    /// for object in &mut reader {
    ///     if let Object::Signature(signature) = object? {
    ///         signatures.push(signature);
    ///     }
    /// }
    /// // The reader returned None: the manifest is complete, and the tee
    /// // had all that the signatures sign.
    /// let (_, hash) = reader.into_parts();
    /// assert_eq!(hash.finalize(), Sha256::digest(signed.as_bytes()));
    /// assert_eq!(signatures.len(), 1);
    /// # Ok::<(), uapi16::Error>(())
    /// ```
    ///
    /// [`Error::io_error`]: crate::Error::io_error
    /// [`MAX_RECORD_SIZE`]: crate::MAX_RECORD_SIZE
    pub fn open_with_tee(input: R, tee: T) -> Reader<R, T> {
        Reader {
            input: BufReader::with_capacity(READ_SIZE, input),
            decoder: Decoder::new(),
            root: None,
            failed: false,
            tee,
        }
    }

    /// A reader of `input` without a buffer, for an input that is fed:
    /// [`Fed`], and the input of the C API, which is fed for its fed
    /// reader, as [`Reader::new`] has it.
    pub(crate) fn unbuffered(input: R, tee: T) -> Reader<R, T> {
        Reader {
            input: BufReader::with_capacity(0, input),
            decoder: Decoder::new(),
            root: None,
            failed: false,
            tee,
        }
    }

    /// How many bytes the reader buffers of its input.
    #[cfg(test)]
    pub(crate) fn buffer_capacity(&self) -> usize {
        self.input.capacity()
    }

    /// The root file object of the manifest, once [`Reader::next`]
    /// returned it as [`Object::Root`].
    pub fn root(&self) -> Option<&RootObject> {
        self.root.as_ref()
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
    /// finish a hash of the signed part once the reader returned the first
    /// signature object.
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

    /// Whether an error ended the reading, after which [`Reader::next`]
    /// returns nothing more.
    #[cfg(feature = "capi")]
    pub(crate) fn has_failed(&self) -> bool {
        self.failed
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
                Err(e) => {
                    self.failed = true;
                    return Err(e);
                }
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
                self.failed = e.kind() != io::ErrorKind::WouldBlock;
                return Err(self.decoder.input_error(e));
            }
        };
        if input.is_empty() {
            self.decoder.end_feed();
        } else {
            let taken = self.decoder.feed(input);
            self.input.consume(taken);
        }
        Ok(())
    }
}

impl<R: Read, T: Write> Iterator for Reader<R, T> {
    type Item = Result<Object, Error>;

    fn next(&mut self) -> Option<Result<Object, Error>> {
        if self.failed {
            return None;
        }
        match self.pull() {
            Ok(Step::Root(root)) => {
                self.root = Some(RootObject::clone(&root));
                Some(Ok(Object::Root(root)))
            }
            Ok(Step::Object(object)) => Some(Ok(object)),
            Ok(Step::End) => None,
            Ok(Step::Input) => unreachable!("pull() feeds the decoder what it asks for"),
            Err(e) => Some(Err(e)),
        }
    }
}

impl<R: Read, T: Write> FusedIterator for Reader<R, T> {}

/// A write of a [`Writer`] that failed, or the handing over of what it
/// wrote to its tee: the number of its record, where the writer knows it,
/// and what it says of that.
#[derive(Debug)]
struct FailedWrite {
    record_number: Option<u64>,
    said: String,
}

impl FailedWrite {
    /// The errno of the error that every call after the write fails with.
    const ERRNO: Errno = Errno::STALE;

    /// The write of the record with the number `record_number`, which
    /// failed with `error`.
    fn new(record_number: Option<u64>, error: &io::Error) -> FailedWrite {
        let said = match record_number {
            Some(record_number) => format!("the write of record {} failed earlier: {}", record_number, error),
            None => format!("the write of a record failed earlier: {}", error),
        };
        FailedWrite { record_number, said }
    }

    /// The record with the number `record_number`, which went out, and
    /// which the tee failed to take with `error`. Only a writer that knows
    /// the number has a tee that takes something.
    fn tee(record_number: Option<u64>, error: &io::Error) -> FailedWrite {
        let said = match record_number {
            Some(record_number) => format!(
                "record {} went out, and handing it over failed earlier: {}",
                record_number, error
            ),
            None => format!("a record went out, and handing it over failed earlier: {}", error),
        };
        FailedWrite { record_number, said }
    }

    /// The error of a call that comes after the write: an I/O error of
    /// [`FailedWrite::ERRNO`] about the record of the write, which says
    /// what the write failed with.
    fn error(&self) -> Error {
        Error::new(ErrorKind::Io, self.said.clone())
            .caused_by(io::Error::from(FailedWrite::ERRNO))
            .in_record(self.record_number)
    }
}

/// Writes a manifest record by record.
///
/// [`Writer::begin`] writes the root file object, [`Writer::write_file`] the
/// file objects, [`Writer::write_signature`] the signature objects after them
/// and [`Writer::finish`] the trailer object. A manifest without its
/// trailer is one a reader takes as incomplete, so a writer that is
/// dropped before it finished leaves nothing that passes for a manifest.
///
/// Every object is one record of the JSON text sequence: a record
/// separator, the object with its keys sorted and without whitespace, and
/// a newline, the way `systemd-manifest` writes it. A field that says
/// nothing is left out. So is the inode type where the specification
/// implies it, on the root file object and on regular files. Each
/// record goes out in one write, so a file wants a `BufWriter` around it.
///
/// The root file object says what the manifest records in `features` and
/// which order it lists its file objects in in `order`. The writer checks
/// every object against them as a [`Reader`] does: an object
/// has no fields of features the manifest does not record, it comes right
/// after the object of its directory, and it keeps to the order. It checks
/// what an object is itself as a reader does too: the fields its inode
/// type permits, the value of every field and every string it writes, and
/// the fields against each other. An object with more than one fault is
/// refused for the one a reader finds first. The one fault a reader does
/// not find is an encoding that is not in lower case: a reader lowers its
/// case, and the writer refuses it. No record is larger than
/// [`MAX_RECORD_SIZE`], its record separator included, and no file object
/// has more than [`MAX_CONTENTS`] contents objects. An object the writer
/// refuses is not written, and the writer goes on as if it had not been
/// given it. A write that fails ends the writer: every later call fails
/// with an [`ErrorKind::Io`] error that names the write that failed. So
/// does a tee that fails, see [`Writer::begin_with_tee`].
///
/// A new root file object, [`RootObject::default`], records the default
/// features and declares the code point order. One without an order makes
/// a manifest that declares none, whose file objects come in the order the
/// writer is given them.
///
/// The writer leaves out what the manifest says without it: where the
/// manifest records them, a flag that is cleared, `readOnly` of false,
/// `gptFlags` of 0 and extended attributes there are none of, and
/// `features` if they are the default ones. It leaves out the hash of no
/// data next to the size 0, as the specification recommends. Without an
/// encoding the specification says that the encoded size and hash should
/// not be there. The writer leaves them out next to the original ones, and
/// writes one that is the only statement of the size or the hash: written
/// as the original size or hash it would come back as another field, and
/// left out it would be lost. The writer also leaves out every field a
/// [`Reader`] filled in, see [`FilledIn`]. So what a reader
/// returns can be written back with the root file object it read. A record
/// close to [`MAX_RECORD_SIZE`] can grow past it on the way back, as the
/// writer writes some values in another form than a manifest may have them
/// in: a UUID with its hyphens, and the value of an extended attribute as
/// text where it can. The writer refuses such a record.
///
/// ```
/// use uapi16::{FileObject, NameBuf, Object, Reader, RootObject, Writer};
///
/// let root = RootObject::default();
/// let mut file = FileObject::new(NameBuf::new("a")?);
/// file.set_size(Some(3));
/// let mut writer = Writer::begin(Vec::new(), &root)?;
/// writer.write_file(&file)?;
/// let bytes = writer.finish()?;
/// assert_eq!(
///     String::from_utf8_lossy(&bytes),
///     concat!(
///         "\x1e{\"mediaType\":\"application/vnd.uapi.16.manifest\",\"order\":\"codepoint\"}\n",
///         "\x1e{\"name\":\"a\",\"size\":3}\n",
///         "\x1e{\"mediaType\":\"application/vnd.uapi.16.trailer\"}\n",
///     )
/// );
/// let mut reader = Reader::open(&bytes[..]);
/// assert!(matches!(reader.next(), Some(Ok(Object::Root(read))) if read.order() == root.order()));
/// assert!(matches!(reader.next(), Some(Ok(Object::File(object))) if *object == file));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// A copy of a manifest writes back what a reader returns, one object at
/// a time. The writer starts with the root file object, which the reader
/// returns first:
///
/// ```
/// use uapi16::{Object, Reader, Writer};
///
/// let manifest = concat!(
///     "\x1e{\"mediaType\":\"application/vnd.uapi.16.manifest\"}\n",
///     "\x1e{\"name\":\"a\",\"size\":3}\n",
///     "\x1e{\"mediaType\":\"application/vnd.uapi.16.trailer\"}\n",
/// );
/// let mut reader = Reader::open(manifest.as_bytes());
/// let Some(Object::Root(root)) = reader.next().transpose()? else {
///     unreachable!("a reader returns the root file object first");
/// };
/// let mut writer = Writer::begin(Vec::new(), &root)?;
/// for object in &mut reader {
///     match object? {
///         Object::File(file) => writer.write_file(&file)?,
///         Object::Signature(signature) => writer.write_signature(&signature)?,
///         _ => {}
///     }
/// }
/// assert_eq!(writer.finish()?, manifest.as_bytes());
/// # Ok::<(), uapi16::Error>(())
/// ```
///
/// [`FilledIn`]: crate::FilledIn
/// [`MAX_CONTENTS`]: crate::MAX_CONTENTS
/// [`MAX_RECORD_SIZE`]: crate::MAX_RECORD_SIZE
#[derive(Debug)]
pub struct Writer<W, T = io::Sink> {
    out: W,
    encoder: Encoder,
    /// The write that failed, which ended the writer.
    failed: Option<FailedWrite>,
    /// What the signed part goes to, see [`Writer::begin_with_tee`].
    tee: T,
}

impl<W: Write> Writer<W> {
    /// Starts a manifest in `out` with the root file object `root`.
    pub fn begin(out: W, root: &RootObject) -> Result<Writer<W>, Error> {
        Writer::begin_with_tee(out, root, io::sink())
    }

    /// Starts a writer behind a signed part that the caller wrote to `out`
    /// itself, byte for byte as the tee of a [`Reader`] got it: a signer
    /// that adds a signature to a manifest that another program wrote, or
    /// that was signed before, copies the signed part, then the signature
    /// objects it read, and adds its own. The writer writes signature
    /// objects and the trailer object only: [`Writer::write_file`] fails as
    /// after a signature object. It writes nothing here. It does not know how
    /// many records the signed part has, so its errors name no record.
    ///
    /// ```
    /// use std::io::Read;
    /// use uapi16::{Object, Reader, SignatureObject, Writer};
    ///
    /// # let manifest = b"\x1e{\"mediaType\":\"application/vnd.uapi.16.manifest\"}\n\
    /// #     \x1e{\"mechanism\":\"pkcs7\",\"mediaType\":\"application/vnd.uapi.16.signature\"}\n\
    /// #     \x1e{\"mediaType\":\"application/vnd.uapi.16.trailer\"}\n";
    /// // The tee copies the signed part.
    /// let mut reader = Reader::open_with_tee(&manifest[..], Vec::new());
    /// let mut signatures = Vec::new();
    /// for object in reader.by_ref() {
    ///     if let Object::Signature(signature) = object? {
    ///         signatures.push(signature);
    ///     }
    /// }
    /// // The reader read the trailer: the manifest is whole.
    /// let (_, copy) = reader.into_parts();
    /// let mut writer = Writer::begin_signatures(copy);
    /// for signature in &signatures {
    ///     writer.write_signature(signature)?;
    /// }
    /// // A signer makes its signature over the copy up to here.
    /// writer.write_signature(&SignatureObject::new("openpgp"))?;
    /// let manifest = writer.finish()?;
    /// assert_eq!(Reader::open(&manifest[..]).filter(|o| matches!(o, Ok(Object::Signature(_)))).count(), 2);
    /// # Ok::<(), uapi16::Error>(())
    /// ```
    pub fn begin_signatures(out: W) -> Writer<W> {
        Writer::behind_signed_part(out, io::sink())
    }
}

impl<W: Write, T: Write> Writer<W, T> {
    /// Starts a manifest in `out` with the root file object `root`, as
    /// [`Writer::begin`] does, and hands what it writes of the signed part
    /// to `tee`: the record of the root here, and that of each file object
    /// as [`Writer::write_file`] writes it. The tee gets each record once it
    /// went out, whole, so it has all of the signed part before the first call
    /// of [`Writer::write_signature`]: a signer finishes its digest then, and
    /// makes the signature that it passes to that call. A record of a
    /// signature object or of the trailer is no part of the signed part, and
    /// the tee gets none of them.
    ///
    /// A tee that fails ends the writer as a write that fails does: the
    /// record went out all the same, and the tee missed it. The call that
    /// handed it the record fails with an error of the kind
    /// [`ErrorKind::Callback`], every later call with one of the kind
    /// [`ErrorKind::Io`] that says so. A tee that fails here fails this
    /// call: the root went out, and there is no writer.
    ///
    /// A digest that the tee computes is finished through
    /// [`Writer::tee_mut`] before the call of [`Writer::write_signature`]. One
    /// that has to be taken to be finished is taken out with
    /// [`std::mem::take`] where its type has a [`Default`]:
    ///
    /// ```
    /// use uapi16::{FileObject, NameBuf, RootObject, Sha256, Sha256Context, SignatureObject, Writer};
    ///
    /// let mut writer = Writer::begin_with_tee(Vec::new(), &RootObject::default(), Sha256Context::new())?;
    /// writer.write_file(&FileObject::new(NameBuf::new("a")?))?;
    /// let signed = writer.get_ref().clone();
    /// let digest = std::mem::take(writer.tee_mut()).finalize();
    /// assert_eq!(digest, Sha256::digest(&signed));
    /// let mut signature = SignatureObject::new("pkcs7");
    /// // A signer makes the data of the signature from the digest.
    /// signature.set_data(Some(digest.as_bytes().to_vec()));
    /// writer.write_signature(&signature)?;
    /// writer.finish()?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn begin_with_tee(out: W, root: &RootObject, tee: T) -> Result<Writer<W, T>, Error> {
        let encoder = Encoder::start(root)?;
        let mut writer = Writer {
            out,
            encoder,
            failed: None,
            tee,
        };
        writer.write_out(Some(ROOT_RECORD), true)?;
        Ok(writer)
    }

    /// What [`Writer::begin_signatures`] makes, with the tee `tee`, which
    /// gets nothing: the writer writes nothing of the signed part. The C
    /// API has the type of its writer of records take its callback.
    pub(crate) fn behind_signed_part(out: W, tee: T) -> Writer<W, T> {
        Writer {
            out,
            encoder: Encoder::behind_signed_part(),
            failed: None,
            tee,
        }
    }

    /// Writes the file object `object`.
    pub fn write_file(&mut self, object: &FileObject) -> Result<(), Error> {
        self.send_record(|encoder| encoder.encode_file(object), true)
    }

    /// Writes a signature object. No file object can follow it: it would
    /// be one the signature does not cover.
    pub fn write_signature(&mut self, signature: &SignatureObject) -> Result<(), Error> {
        self.send_record(|encoder| encoder.encode_signature(signature), false)
    }

    /// Ends the manifest with the trailer object, flushes what it was
    /// written to and returns it.
    pub fn finish(mut self) -> Result<W, Error> {
        let record_number = self.encoder.next_record;
        self.send_record(Encoder::encode_trailer, false)?;
        self.out.flush().map_err(|e| Error::from(e).in_record(record_number))?;
        Ok(self.out)
    }

    /// The tee of the writer, see [`Writer::begin_with_tee`], such as to
    /// finish a digest of the signed part before the first signature
    /// object.
    pub fn tee_mut(&mut self) -> &mut T {
        &mut self.tee
    }

    /// Whether a write that failed ended the writer, or the tee that failed
    /// to take what it wrote.
    #[cfg(feature = "capi")]
    pub(crate) fn has_failed(&self) -> bool {
        self.failed.is_some()
    }

    /// The number of the record that is written next, counting from 0 for
    /// the root: the number a record that is refused would have had. The C
    /// API names that record in an error about an object that it refuses
    /// itself. A writer behind a signed part does not know it.
    #[cfg(feature = "capi")]
    pub(crate) fn next_record(&self) -> Option<u64> {
        self.encoder.next_record
    }

    /// What the manifest is written to. Every method writes its record to
    /// it before it returns, so it has the manifest up to the last record.
    /// Before the first signature object, that is what the signature
    /// objects sign.
    pub fn get_ref(&self) -> &W {
        &self.out
    }

    /// What the manifest is written to, to change it, such as to flush it
    /// in between. Writing to it directly breaks the manifest the writer
    /// writes. The writer holds nothing back: every method writes its whole
    /// record to it before it returns.
    pub fn get_mut(&mut self) -> &mut W {
        &mut self.out
    }

    /// Writes out the record that `encode` has the encoder put together,
    /// which is one of the signed part where `signed` says so. After a write
    /// that failed the encoder is given nothing more.
    fn send_record(
        &mut self,
        encode: impl FnOnce(&mut Encoder) -> Result<(), Error>,
        signed: bool,
    ) -> Result<(), Error> {
        if let Some(failed) = &self.failed {
            return Err(failed.error());
        }
        let record_number = self.encoder.next_record;
        encode(&mut self.encoder)?;
        self.write_out(record_number, signed)
    }

    /// Writes out the record the encoder put together, the one with the
    /// number `record_number`, where the writer knows it, in one write, and
    /// hands it to the tee where `signed` says that it is one of the signed
    /// part. A write that fails is the last one: the encoder has taken the
    /// record by then, and a part of it may be written. So is one that the
    /// tee fails to take.
    fn write_out(&mut self, record_number: Option<u64>, signed: bool) -> Result<(), Error> {
        let written = self.out.write_all(&self.encoder.record).map_err(|e| {
            self.failed = Some(FailedWrite::new(record_number, &e));
            Error::from(e).in_record(record_number)
        });
        let teed = match written {
            Ok(()) if signed => self.tee.write_all(&self.encoder.record).map_err(|e| {
                self.failed = Some(FailedWrite::tee(record_number, &e));
                Error::callback(e).in_record(record_number)
            }),
            written => written,
        };
        self.encoder.clear_record();
        teed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ManifestProblem;
    use crate::testing::{
        directory, everything, manifest, name, read_whole, read_whole_from, record, recording_all, sequence,
        unordered_root, with_root, write_whole, Whole, EMPTY, PIECES, ROOT, SIGNATURE, TRAILER,
    };
    use crate::writer::RECORD_CAPACITY;
    use crate::{InodeType, Name, Sha256, Sha256Context, MAX_RECORD_SIZE, RECORD_SEPARATOR};
    use rustix::pipe::PipeFlags;
    use std::collections::BTreeMap;
    use std::fs::File;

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
        assert!(matches!(reader.next(), Some(Ok(Object::Root(root))) if *root == unordered_root()));
        assert_eq!(reader.root(), Some(&unordered_root()));
        assert_eq!(reader.record_number(), 0);
        assert_eq!(*reader.tee_mut(), sequence(&[ROOT]));
        // Records of whitespace do not count, objects that are passed over
        // do.
        assert!(matches!(reader.next(), Some(Ok(Object::File(object))) if object.name() == "a"));
        assert_eq!(reader.record_number(), 1);
        assert!(matches!(reader.next(), Some(Ok(Object::File(object))) if object.name() == "b"));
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
                assert!(matches!(reader.next(), Some(Ok(Object::File(object))) if object.name() == name));
            }
            for _ in 0..2 {
                assert!(matches!(reader.next(), Some(Ok(Object::Signature(_)))));
                assert_eq!(*reader.tee_mut(), bytes[..signed], "{} at a time", step);
            }
            let e = reader.next().unwrap().unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Manifest(ManifestProblem::ContainsNulByte));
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
        said: bool,
    }

    impl Read for Hiccups<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.blocking && !self.said {
                self.said = true;
                return Err(io::ErrorKind::WouldBlock.into());
            }
            self.said = false;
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
                said: false,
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
                    Ok(Object::Root(root)) => read.root = *root,
                    Ok(Object::File(object)) => read.objects.push(*object),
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
    /// inside a record is not complete, and nothing may follow its trailer.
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
            assert!(matches!(&objects[0], Object::Root(root) if **root == whole.root));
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
            // the error.
            let e = reader.feed(b"x").unwrap_err();
            if ended {
                assert_eq!(e.kind(), ErrorKind::InvalidArgument);
            } else {
                assert_eq!(e.io_error().and_then(io::Error::raw_os_error), Some(libc::ESTALE));
            }
        }
    }

    /// Fails every write with an error of the kind `kind`, once it took
    /// `room` bytes.
    #[derive(Debug)]
    struct FullTee {
        room: usize,
        kind: io::ErrorKind,
    }

    impl Write for FullTee {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            if data.len() > self.room {
                return Err(self.kind.into());
            }
            self.room -= data.len();
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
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

    /// No record is larger than MAX_RECORD_SIZE, its record separator
    /// included, which is how a reader counts it too. A larger one is not
    /// written, and the writer goes on.
    #[test]
    fn the_largest_record() {
        // An object whose record is as large as one with the name `name_of`
        // and an extended attribute, plus `pad` bytes.
        let padded = |name_of: &str, pad: usize| {
            let mut object = FileObject::new(name(name_of));
            object
                .inode_mut()
                .set_user_xattrs(Some(BTreeMap::from([("p".to_string(), vec![b'x'; pad])])));
            object
        };
        // The separator and the newline are not in what record() returns.
        let frame = record(&padded("a", 0)).len() + 2;
        let (root, _) = recording_all();
        let mut writer = Writer::begin(Vec::new(), &root).unwrap();
        let before = writer.get_ref().len();
        let e = writer
            .write_file(&padded("a", MAX_RECORD_SIZE - frame + 1))
            .unwrap_err();
        assert_eq!(
            (e.kind(), e.record_number(), e.name()),
            (ErrorKind::Manifest(ManifestProblem::RecordTooLarge), Some(1), Some("a"))
        );
        assert_eq!(
            e.to_string(),
            format!("manifest record exceeds {} bytes", MAX_RECORD_SIZE)
        );
        assert_eq!(writer.get_ref().len(), before);
        assert!(writer.encoder.record.capacity() <= RECORD_CAPACITY);
        // A directory that is not written is not the directory of what
        // comes next.
        let mut large = padded("d", MAX_RECORD_SIZE);
        large.set_inode_type(InodeType::Directory);
        let e = writer.write_file(&large).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Manifest(ManifestProblem::RecordTooLarge));
        let e = writer.write_file(&FileObject::new(name("d/x"))).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Manifest(ManifestProblem::Misplaced));
        // The largest one, which a reader takes.
        let largest = padded("a", MAX_RECORD_SIZE - frame);
        writer.write_file(&largest).unwrap();
        assert_eq!(writer.get_ref().len() - before, MAX_RECORD_SIZE);
        assert!(writer.encoder.record.capacity() <= RECORD_CAPACITY);
        let mut signature = SignatureObject::new("pkcs7");
        signature.data = Some(vec![0; MAX_RECORD_SIZE]);
        let e = writer.write_signature(&signature).unwrap_err();
        assert_eq!(
            (e.kind(), e.record_number()),
            (ErrorKind::Manifest(ManifestProblem::RecordTooLarge), Some(2))
        );
        let bytes = writer.finish().unwrap();
        let m = read_whole(&bytes).unwrap();
        assert_eq!(m.objects.len(), 1);
        assert_eq!(m.objects[0].inode().user_xattr_map(), largest.inode().user_xattr_map());
        // What a reader read, the writer writes back.
        assert_eq!(write_whole(&m).unwrap(), bytes);
        // The root file object's record is record 0.
        let mut root = recording_all().0;
        root.inode
            .set_user_xattrs(padded("a", MAX_RECORD_SIZE).inode().user_xattr_map().cloned());
        let e = Writer::begin(Vec::new(), &root).unwrap_err();
        assert_eq!(
            (e.kind(), e.record_number()),
            (ErrorKind::Manifest(ManifestProblem::RecordTooLarge), Some(0))
        );
    }

    /// What was written so far is there to be signed: the signature
    /// objects sign what comes before the first of them.
    #[test]
    fn what_was_written_can_be_signed() {
        let mut writer = Writer::begin(Vec::new(), &RootObject::default()).unwrap();
        writer.write_file(&FileObject::new(name("a"))).unwrap();
        let signed = writer.get_ref().len();
        let hash = Sha256::digest(writer.get_ref());
        let mut signature = SignatureObject::new("pkcs7");
        signature.data = Some(hash.as_bytes().to_vec());
        writer.write_signature(&signature).unwrap();
        let bytes = writer.finish().unwrap();
        // A reader hands the same bytes to its tee.
        let mut reader = Reader::open_with_tee(&bytes[..], Sha256Context::new());
        let objects: Vec<_> = reader.by_ref().collect::<Result<_, _>>().unwrap();
        assert_eq!(objects.len(), 3);
        assert_eq!(reader.into_parts().1.finalize(), hash);
        assert_eq!(Sha256::digest(&bytes[..signed]), hash);
    }

    /// What the writer writes to is lent out as it is, with every record
    /// written so far in it.
    #[test]
    fn lends_out_what_it_writes_to() {
        let mut writer = Writer::begin(Vec::new(), &unordered_root()).unwrap();
        let root = sequence(&[ROOT]);
        assert_eq!(writer.get_mut(), &root);
        writer.get_mut().flush().unwrap();
        assert_eq!(writer.finish().unwrap(), sequence(&[ROOT, TRAILER]));
    }

    /// The tee of a writer gets the records of the signed part as they go
    /// out, whole: the root and the file objects, and no signature object
    /// and no trailer. So it has all of the signed part before the first
    /// signature object, in a manifest of the root alone as well, and a
    /// reader hands its tee the same bytes.
    #[test]
    fn the_tee_of_a_writer() {
        for files in [0, 2] {
            let mut writer = Writer::begin_with_tee(Vec::new(), &RootObject::default(), Vec::new()).unwrap();
            for i in 0..files {
                writer.write_file(&FileObject::new(name(&format!("f{}", i)))).unwrap();
            }
            let signed = writer.get_ref().clone();
            assert_eq!(*writer.tee_mut(), signed);
            writer.write_signature(&SignatureObject::new("pkcs7")).unwrap();
            assert_eq!(*writer.tee_mut(), signed);
            let bytes = writer.finish().unwrap();
            let mut reader = Reader::open_with_tee(&bytes[..], Vec::new());
            assert!(reader.by_ref().all(|object| object.is_ok()));
            assert_eq!(reader.into_parts().1, signed);
        }
    }

    /// A second signer copies a signed manifest: the signed part as the tee
    /// of its reader got it, then, once the reader read the trailer, a
    /// writer behind it with the signature objects it read and its own.
    /// Both sign the same bytes. So does a signer of a manifest that was
    /// not signed. A manifest that is cut is refused before the signer gets
    /// to sign.
    #[test]
    fn a_second_signer() {
        let signed = sequence(&[ROOT, r#"{"name":"a","size":0}"#]);
        let first = SignatureObject::new("pkcs7");
        let mut second = SignatureObject::new("openpgp");
        second.set_data(Some(Sha256::digest(&signed).as_bytes().to_vec()));
        let signatures = [&sequence(&[SIGNATURE])[..], &[]];
        for signature in signatures {
            let bytes = [&signed[..], signature, &sequence(&[TRAILER])].concat();
            let mut reader = Reader::open_with_tee(&bytes[..], Vec::new());
            let mut read = Vec::new();
            for object in reader.by_ref() {
                if let Object::Signature(signature) = object.unwrap() {
                    read.push(signature);
                }
            }
            let (_, copy) = reader.into_parts();
            assert_eq!(copy, signed);
            let mut writer = Writer::begin_signatures(copy);
            assert_eq!(*writer.get_ref(), signed);
            for signature in &read {
                writer.write_signature(signature).unwrap();
            }
            writer.write_signature(&second).unwrap();
            let copied = writer.finish().unwrap();

            let mut reader = Reader::open_with_tee(&copied[..], Vec::new());
            let objects: Vec<Object> = reader.by_ref().collect::<Result<_, _>>().unwrap();
            assert_eq!(reader.into_parts().1, signed);
            let got: Vec<&SignatureObject> = objects
                .iter()
                .filter_map(|object| match object {
                    Object::Signature(signature) => Some(signature),
                    _ => None,
                })
                .collect();
            assert_eq!(got.len(), read.len() + 1);
            assert_eq!(*got[got.len() - 1], second);
            if !read.is_empty() {
                assert_eq!(got[0].mechanism(), first.mechanism());
            }
        }

        let cut = [&signed[..], &sequence(&[SIGNATURE])].concat();
        let e = Reader::open(&cut[..]).find_map(Result::err).unwrap();
        assert_eq!(e.kind(), ErrorKind::Manifest(ManifestProblem::NoTrailer));
    }

    /// A writer behind a signed part writes nothing before its first
    /// record, and takes no file object, which it refuses as one after a
    /// signature object, and goes on. It does not know how many records
    /// came before, so no error of it names a record: neither one about an
    /// object nor one of a write that failed, which ends it.
    #[test]
    fn a_writer_behind_a_signed_part() {
        let mut writer = Writer::begin_signatures(Vec::new());
        assert!(writer.get_ref().is_empty());
        let e = writer.write_file(&FileObject::new(name("a"))).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Manifest(ManifestProblem::FileAfterSignature));
        assert_eq!((e.record_number(), e.name()), (None, Some("a")));
        let e = writer.write_signature(&SignatureObject::new("a\0")).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Manifest(ManifestProblem::InvalidString));
        assert_eq!(e.record_number(), None);
        assert!(e.to_string().starts_with("signature object: "));
        writer.write_signature(&SignatureObject::new("pkcs7")).unwrap();
        let pkcs7 = r#"{"mechanism":"pkcs7","mediaType":"application/vnd.uapi.16.signature"}"#;
        assert_eq!(writer.finish().unwrap(), sequence(&[pkcs7, TRAILER]));

        let out = FullTee {
            room: 0,
            kind: io::ErrorKind::Other,
        };
        let mut writer = Writer::begin_signatures(out);
        let e = writer.write_signature(&SignatureObject::new("pkcs7")).unwrap_err();
        assert_eq!((e.kind(), e.record_number()), (ErrorKind::Io, None));
        let first = io::Error::from(io::ErrorKind::Other);
        let ended = (
            ErrorKind::Io,
            Some(libc::ESTALE),
            None,
            format!("the write of a record failed earlier: {}", first),
        );
        assert_eq!(
            facts(&writer.write_signature(&SignatureObject::new("pkcs7")).unwrap_err()),
            ended
        );
        assert_eq!(facts(&writer.finish().map(drop).unwrap_err()), ended);
    }

    /// A tee that fails ends the writer as a write that fails does: at the
    /// root, which leaves no writer, and at a file object, whose record went
    /// out all the same. Every later call fails, and says why.
    #[test]
    fn a_tee_that_fails_ends_the_writer() {
        let root = sequence(&[ROOT]);
        for kind in [io::ErrorKind::Other, io::ErrorKind::WouldBlock] {
            let tee = FullTee { room: 0, kind };
            let e = Writer::begin_with_tee(Vec::new(), &unordered_root(), tee).unwrap_err();
            assert_eq!((e.kind(), e.record_number()), (ErrorKind::Callback, Some(0)));
            let tee = FullTee { room: root.len(), kind };
            let mut writer = Writer::begin_with_tee(Vec::new(), &unordered_root(), tee).unwrap();
            let e = writer.write_file(&FileObject::new(name("a"))).unwrap_err();
            assert_eq!((e.kind(), e.record_number()), (ErrorKind::Callback, Some(1)));
            assert_eq!(e.io_error().map(io::Error::kind), Some(io::ErrorKind::Other));
            assert_eq!(*writer.get_ref(), sequence(&[ROOT, r#"{"name":"a"}"#]));
            let later = [
                writer.write_file(&FileObject::new(name("b"))).unwrap_err(),
                writer.write_signature(&SignatureObject::new("pkcs7")).unwrap_err(),
                writer.finish().map(drop).unwrap_err(),
            ];
            for e in later {
                assert_eq!((e.kind(), e.record_number()), (ErrorKind::Io, Some(1)));
                assert_eq!(e.io_error().and_then(io::Error::raw_os_error), Some(libc::ESTALE));
                assert!(e
                    .to_string()
                    .starts_with("record 1 went out, and handing it over failed earlier: "));
            }
        }
    }

    /// Notes every write and every flush, and fails the write `fail_at`.
    #[derive(Debug, Default)]
    struct Calls {
        writes: Vec<usize>,
        flushes: usize,
        fail_at: Option<usize>,
    }

    impl Write for Calls {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            if self.fail_at == Some(self.writes.len()) {
                return Err(io::Error::from_raw_os_error(libc::ENOSPC));
            }
            self.writes.push(data.len());
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            self.flushes += 1;
            Ok(())
        }
    }

    #[test]
    fn a_record_is_one_write() {
        let mut calls = Calls::default();
        let (root, root_text) = recording_all();
        let mut writer = Writer::begin(&mut calls, &root).unwrap();
        writer.write_file(&directory("a")).unwrap();
        writer.write_file(&everything()).unwrap();
        let mut empty = FileObject::new(name("empty"));
        empty.set_sha256(EMPTY.parse().ok());
        writer.write_file(&empty).unwrap();
        writer.finish().unwrap();
        assert_eq!(calls.writes.len(), 5);
        assert_eq!(calls.writes[0], sequence(&[root_text.as_str()]).len());
        assert_eq!(calls.writes[4], sequence(&[TRAILER]).len());
        assert_eq!(calls.flushes, 1);
        // An error of what is written to is the writer's, about the record
        // it wrote.
        for (fail_at, record_number) in [(0, 0), (1, 1)] {
            let mut calls = Calls {
                fail_at: Some(fail_at),
                ..Calls::default()
            };
            let e = Writer::begin(&mut calls, &RootObject::default())
                .and_then(|mut writer| writer.write_file(&FileObject::new(name("a"))))
                .unwrap_err();
            assert_eq!((e.kind(), e.record_number()), (ErrorKind::Io, Some(record_number)));
            assert_eq!(e.io_error().and_then(io::Error::raw_os_error), Some(libc::ENOSPC));
        }
    }

    /// What the tests compare of an error of a writer: its kind, the errno
    /// of its I/O error, the number of its record and what it says.
    fn facts(e: &Error) -> (ErrorKind, Option<i32>, Option<u64>, String) {
        (
            e.kind(),
            e.io_error().and_then(io::Error::raw_os_error),
            e.record_number(),
            e.to_string(),
        )
    }

    /// Makes every later call on `writer`, whose write of the record
    /// `record_number` failed with `first`: write_file() with `again`,
    /// write_signature() and finish(). Each fails with an I/O error of ESTALE
    /// about that record, which says what the write failed with.
    fn later_calls_fail<W: Write>(mut writer: Writer<W>, again: &FileObject, record_number: u64, first: &io::Error) {
        let ended = (
            ErrorKind::Io,
            Some(libc::ESTALE),
            Some(record_number),
            format!("the write of record {} failed earlier: {}", record_number, first),
        );
        assert_eq!(facts(&writer.write_file(again).unwrap_err()), ended);
        assert_eq!(
            facts(&writer.write_signature(&SignatureObject::new("pkcs7")).unwrap_err()),
            ended
        );
        assert_eq!(facts(&writer.finish().map(drop).unwrap_err()), ended);
    }

    /// A pipe that does not block: a write to it fails with EAGAIN while it
    /// is full, and a read from it while it is empty.
    #[derive(Debug)]
    struct Pipe {
        /// The end that is read from.
        read_end: File,
        /// What was read from it so far.
        read: Vec<u8>,
    }

    impl Pipe {
        /// How both ends are made: no read or write waits.
        const FLAGS: PipeFlags = PipeFlags::NONBLOCK.union(PipeFlags::CLOEXEC);
        /// More bytes than the pipe takes, which has room for 16 pages at
        /// most.
        const MORE_THAN_FITS: usize = MAX_RECORD_SIZE / 2;

        /// A pipe without a name, and the end of it that is written to.
        fn new() -> (Pipe, File) {
            let (read_end, write_end) = rustix::pipe::pipe_with(Pipe::FLAGS).unwrap();
            let pipe = Pipe {
                read_end: File::from(read_end),
                read: Vec::new(),
            };
            (pipe, File::from(write_end))
        }

        /// Reads the pipe empty, and says how many bytes that were.
        fn drain(&mut self) -> usize {
            let before = self.read.len();
            match self.read_end.read_to_end(&mut self.read) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => panic!("{}", e),
            }
            self.read.len() - before
        }
    }

    /// A pipe that is full fails the write of a record with EAGAIN, and
    /// takes nothing of a record of at most a page. The writer ends there.
    /// Once the pipe is empty, the same object again fails for the write
    /// that failed, and not as a duplicate of itself, and so do
    /// write_signature() and finish(). What the pipe took has no trailer, so
    /// no reader takes it for a manifest that lacks the object.
    #[test]
    fn a_full_pipe_ends_the_writer() {
        let (mut pipe, write_end) = Pipe::new();
        let mut writer = Writer::begin(write_end, &RootObject::default()).unwrap();
        // File objects until the pipe is full. It takes each of their
        // records whole or not at all.
        let small = |number: u64| FileObject::new(name(&format!("{:08}", number)));
        let (failed, e) = (1..=Pipe::MORE_THAN_FITS as u64)
            .find_map(|number| writer.write_file(&small(number)).err().map(|e| (number, e)))
            .unwrap();
        let eagain = io::Error::from_raw_os_error(libc::EAGAIN);
        assert_eq!(
            facts(&e),
            (ErrorKind::Io, Some(libc::EAGAIN), Some(failed), eagain.to_string())
        );
        // The pipe is empty again, and has room for the record.
        pipe.drain();
        later_calls_fail(writer, &small(failed), failed, &eagain);
        // None of them wrote anything. A reader finds every file object
        // before the one that was not written, and no trailer.
        assert_eq!(pipe.drain(), 0);
        let mut reader = with_root(&pipe.read[..]).unwrap();
        for number in 1..failed {
            assert!(matches!(reader.next(), Some(Ok(Object::File(object))) if object.name() == small(number).name()));
        }
        let e = reader.next().unwrap().unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Manifest(ManifestProblem::NoTrailer));
    }

    /// A record of more than a page that the pipe has no room for is cut
    /// off: the pipe takes a part of it before the write fails. The writer
    /// ends there as well, and nothing follows that part, where a trailer
    /// would end a manifest with a broken record in it.
    #[test]
    fn a_record_cut_off_ends_the_writer() {
        let (mut pipe, write_end) = Pipe::new();
        let (root, root_text) = recording_all();
        let mut large = FileObject::new(name("large"));
        let pad = vec![b'x'; Pipe::MORE_THAN_FITS];
        large
            .inode_mut()
            .set_user_xattrs(Some(BTreeMap::from([("p".to_string(), pad)])));
        let mut writer = Writer::begin(write_end, &root).unwrap();
        let eagain = io::Error::from_raw_os_error(libc::EAGAIN);
        let e = writer.write_file(&large).unwrap_err();
        assert_eq!(
            facts(&e),
            (ErrorKind::Io, Some(libc::EAGAIN), Some(1), eagain.to_string())
        );
        // The pipe took the root file object and a part of the record.
        pipe.drain();
        let whole = sequence(&[root_text.as_str(), record(&large).as_str()]);
        assert!(whole.starts_with(&pipe.read));
        assert!(sequence(&[root_text.as_str()]).len() < pipe.read.len() && pipe.read.len() < whole.len());
        later_calls_fail(writer, &large, 1, &eagain);
        // None of them wrote anything. A reader finds the record that was
        // cut off, and nothing behind it.
        assert_eq!(pipe.drain(), 0);
        let e = read_whole(&pipe.read).unwrap_err();
        assert_eq!(
            (e.kind(), e.record_number()),
            (ErrorKind::Manifest(ManifestProblem::NotJson), Some(1))
        );
    }

    /// Takes `room` bytes and then says that no space is left, as a file
    /// does on a file system that is full. /dev/full has no room at all:
    /// the root file object is not written to it, so no writer begins
    /// there.
    #[derive(Debug)]
    struct Full {
        room: usize,
        taken: Vec<u8>,
    }

    impl Write for Full {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            let n = data.len().min(self.room);
            if n == 0 {
                return Err(io::Error::from_raw_os_error(libc::ENOSPC));
            }
            self.room -= n;
            self.taken.extend_from_slice(&data[..n]);
            Ok(n)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// No space left ends the writer as a pipe that is full does, with a
    /// part of the record written. Room that there is later changes
    /// nothing.
    #[test]
    fn no_space_left_ends_the_writer() {
        // Room for the root file object, for a file object and for half of
        // the record of the next one.
        let before = sequence(&[ROOT, r#"{"name":"a"}"#]);
        let half = sequence(&[r#"{"name":"b"}"#]);
        let half = &half[..half.len() / 2];
        let mut full = Full {
            room: before.len() + half.len(),
            taken: Vec::new(),
        };
        let mut writer = Writer::begin(&mut full, &unordered_root()).unwrap();
        writer.write_file(&FileObject::new(name("a"))).unwrap();
        let b = FileObject::new(name("b"));
        let enospc = io::Error::from_raw_os_error(libc::ENOSPC);
        let e = writer.write_file(&b).unwrap_err();
        assert_eq!(
            facts(&e),
            (ErrorKind::Io, Some(libc::ENOSPC), Some(2), enospc.to_string())
        );
        // There is room again, which the writer does not use.
        writer.get_mut().room = MAX_RECORD_SIZE;
        later_calls_fail(writer, &b, 2, &enospc);
        assert_eq!(full.taken, [&before[..], half].concat());
        let e = read_whole(&full.taken).unwrap_err();
        assert_eq!(
            (e.kind(), e.record_number()),
            (ErrorKind::Manifest(ManifestProblem::NotJson), Some(2))
        );
    }
}
