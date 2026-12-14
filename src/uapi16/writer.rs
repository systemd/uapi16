// SPDX-License-Identifier: LGPL-2.1-or-later
//! Writing a manifest to a [`Write`]: a [`Writer`] writes out what an
//! [`Encoder`] puts together.

use std::fmt;
use std::io::{self, Write};

use crate::encoder::Encoder;
use crate::error::{Error, ErrorKind};
use crate::manifest::FinishUnsignedError;
use crate::object::{FileObject, RootObject, SignatureObject};
use crate::record_decoder::ROOT_RECORD;
use crate::verify::{NoVerifier, SignatureVerifier, Untaken, WriterVerifier};

/// A write of a [`Writer`] that failed, or the handing over of what it
/// wrote to its tee: the number of its record, where the writer knows it,
/// the name of its file object, where it is the record of one, and what it
/// says of that.
#[derive(Debug)]
struct FailedWrite {
    record_number: Option<u64>,
    name: Option<String>,
    message: String,
}

impl FailedWrite {
    /// The write of the record with the number `record_number`, where the
    /// writer knows it, of the file object `name`, where it is one, which
    /// failed with `error`.
    fn write(record_number: Option<u64>, name: Option<&str>, error: &io::Error) -> FailedWrite {
        let message = format!("an earlier write failed: {}", error);
        FailedWrite::new(record_number, name, message)
    }

    /// The signature object of the record with the number `record_number`,
    /// which the verifier failed to judge with `error`. It was not written.
    fn verifier(record_number: Option<u64>, error: &Error) -> FailedWrite {
        let message = format!("an earlier write failed: {}", error.message());
        FailedWrite::new(record_number, None, message)
    }

    /// The verifier that the writer could not take, see
    /// [`Writer::with_verifier`], which `error` says why of.
    fn refused(error: &Error) -> FailedWrite {
        let message = format!("an earlier call failed: {}", error.message());
        FailedWrite::new(None, None, message)
    }

    /// The record with the number `record_number` of the file object
    /// `name`, where it is one, which went out, and which the tee failed to
    /// take with `error`. Only a writer that knows the number has a tee
    /// that takes something.
    fn tee(record_number: Option<u64>, name: Option<&str>, error: &io::Error) -> FailedWrite {
        let message = format!("the record went out, and handing it over failed earlier: {}", error);
        FailedWrite::new(record_number, name, message)
    }

    /// What failed in the record `record_number` of the file object
    /// `name`, which says `message`.
    fn new(record_number: Option<u64>, name: Option<&str>, message: String) -> FailedWrite {
        FailedWrite {
            record_number,
            name: name.map(str::to_owned),
            message,
        }
    }

    /// The error of a call that comes after the write: one of the kind
    /// Ended about the record of the write and its file object, which says
    /// what the write failed with.
    fn error(&self) -> Error {
        let error = Error::new(ErrorKind::Ended, self.message.clone()).in_record(self.record_number);
        match &self.name {
            Some(name) => error.named(name.as_str()),
            None => error,
        }
    }
}

/// Writes a manifest record by record.
///
/// [`Writer::open`] makes a writer, which writes nothing yet, and takes its
/// configuration, such as [`Writer::set_max_signatures`]. Then
/// [`Writer::begin`] writes the root file object, [`Writer::write_file`] the
/// file objects, [`Writer::write_signature`] the signature objects after them
/// and [`Writer::finish`] the trailer object. A manifest without its
/// trailer is one a reader takes as truncated, so a writer that is
/// dropped before it finished leaves nothing that passes for a manifest.
///
/// Every object is one record of the JSON text sequence: a record
/// separator, the object with its keys sorted and without whitespace, and
/// a newline, the way `systemd-manifest` writes it. A field that says
/// nothing is left out. So is the inode type where the specification
/// implies it, on the root file object and on regular files. The extension
/// fields of an object come last, in the order of their names, since every
/// field of the specification sorts before them, and each value goes out as
/// its text is, see [`ExtensionValue`]. Each record goes out in one write,
/// so a file wants a `BufWriter` around it.
///
/// Strings have their control characters escaped: those of C0 as JSON
/// needs it, and delete and those of C1, U+0080 to U+009F, as `\u007f` and
/// `\u0080` to `\u009f`, also in the text of an extension value. A terminal
/// takes them as commands, and a manifest can end up on one.
///
/// The root file object says what the manifest records in `features`,
/// which order it lists its file objects in in `order` and which files it
/// lists in `complete`. The writer checks every object against them as a
/// [`Reader`] does: an object has no fields of features the manifest does
/// not record, it comes right after the object of its directory, or, in a
/// manifest that is not complete, with the other objects below a directory
/// that the manifest leaves out, and it keeps to the order. It checks what
/// an object is itself as a reader does too: the fields its inode type
/// permits, the value of every field and every string it writes, and the
/// fields against each other. An object with more than one fault is
/// refused for the one a reader finds first. The one fault a reader does
/// not find is an encoding that is not in lower case: a reader lowers its
/// case, and the writer refuses it. No record is larger than
/// [`MAX_RECORD_SIZE`], its record separator included, no file object
/// has more than [`MAX_CONTENTS`] contents objects, and the writer writes
/// [`DEFAULT_MAX_SIGNATURES`] signature objects at most, unless
/// [`Writer::set_max_signatures`] says otherwise. An object the writer
/// refuses is not written, and the writer goes on as if it had not been
/// given it. A write that fails ends the writer: every later call fails
/// with an [`ErrorKind::Ended`] error that names the write that failed. So
/// does a tee that fails, see [`Writer::open_with_tee`], and a panic of the
/// output, the tee or the verifier that the caller catches.
///
/// A new root file object, [`RootObject::default`], records the default
/// features and declares the code point order. One without an order makes
/// a manifest that declares none, whose file objects come in the order the
/// writer is given them. One that declares the manifest incomplete, see
/// [`RootObject::complete`], lets the writer write file objects without
/// the objects of their directories.
///
/// The writer leaves out what the manifest says without it: where the
/// manifest records them, a flag that is cleared, `readOnly` of false,
/// `gptFlags` that has the flags of `gptFlagNoAuto`,
/// `gptFlagGrowFileSystem` and `readOnly` set where those are true and no
/// other flag, see [`GptPartition`], extended attributes there are none of,
/// `features` if they are the default ones, and `complete` of `yes`. A
/// reader that follows an earlier version of the specification, in which a
/// missing `gptFlags` is 0, refuses a record without it where one of those
/// three fields is true. The writer leaves out the hash of no data next to
/// the size 0, as the specification recommends. Without an encoding the
/// specification says that the encoded size and hash should not be there.
/// The writer leaves them out next to the original ones, and writes one
/// that is the only statement of the size or the hash: written as the
/// original size or hash it would come back as another field, and left out
/// it would be lost. The writer also leaves out every field a [`Reader`]
/// filled in, see [`FilledIn`]. So what a reader returns can be written
/// back with the root file object it read. A record close to
/// [`MAX_RECORD_SIZE`] can grow past it on the way back, as the writer
/// writes some values in another form than a manifest may have them in: a
/// UUID with its hyphens, the value of an extended attribute as text where
/// it can, and delete and the control characters of C1 as escapes. The
/// writer refuses such a record.
///
/// ```
/// use uapi16::{FileObject, NameBuf, Object, Reader, RootObject, Writer};
///
/// let root = RootObject::default();
/// let mut file = FileObject::new(NameBuf::new("a")?);
/// file.set_size(Some(3));
/// let mut writer = Writer::open(Vec::new());
/// writer.begin(&root)?;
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
/// assert!(matches!(reader.next(), Some(Ok(Object::Root(read))) if read.unverified().order() == root.order()));
/// assert!(matches!(reader.next(), Some(Ok(Object::File(object))) if **object.unverified() == file));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// A copy of a manifest writes back what a reader returns, one object at
/// a time, as it is, which a copy may do before anything verified it. The
/// writer starts with the root file object, which the reader returns
/// first:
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
/// let mut writer = Writer::open(Vec::new());
/// writer.begin(root.unverified())?;
/// for object in &mut reader {
///     match object? {
///         Object::File(file) => writer.write_file(file.unverified())?,
///         Object::Signature(signature) => writer.write_signature(&signature)?,
///         _ => {}
///     }
/// }
/// assert_eq!(writer.finish()?, manifest.as_bytes());
/// # Ok::<(), uapi16::Error>(())
/// ```
///
/// [`DEFAULT_MAX_SIGNATURES`]: crate::DEFAULT_MAX_SIGNATURES
/// [`ExtensionValue`]: crate::ExtensionValue
/// [`FilledIn`]: crate::FilledIn
/// [`GptPartition`]: crate::GptPartition
/// [`MAX_CONTENTS`]: crate::MAX_CONTENTS
/// [`MAX_RECORD_SIZE`]: crate::MAX_RECORD_SIZE
/// [`Reader`]: crate::Reader
pub struct Writer<W, T = io::Sink, V = NoVerifier> {
    out: W,
    /// What puts the records together, once the writer began its manifest,
    /// see [`Writer::begin`] and [`Writer::begin_signatures`].
    encoder: Option<Encoder>,
    /// The write that failed, which ended the writer.
    failed: Option<FailedWrite>,
    /// How many signature objects the writer wrote.
    signatures: u64,
    /// How many it writes at most, see [`Writer::set_max_signatures`].
    max_signatures: u64,
    /// Whether the writer writes for a signer, which finishes only with a
    /// signature object, see [`Writer::finish`].
    for_signer: bool,
    /// What the signed part goes to, see [`Writer::open_with_tee`].
    tee: T,
    /// What judges the signature objects before they are written, see
    /// [`Writer::with_verifier`], and [`NoVerifier`] for a writer that has
    /// none.
    verifier: V,
    /// How the writer judges with it, once it took it.
    judging: Option<WriterVerifier<V>>,
    /// The error of a verifier that the writer can't take, which its next
    /// call returns.
    refused: Option<Error>,
    /// Whether a call was left by a panic of what the writer calls out to,
    /// see [`Writer::calling_out`], which ends the writer.
    panicked: bool,
}

impl<W: fmt::Debug, T: fmt::Debug, V> fmt::Debug for Writer<W, T, V> {
    /// What the writer writes to, its tee and how far it got, but not its
    /// verifier, as the manifest writers show none: a verifier of a caller
    /// need not be Debug.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Writer")
            .field("out", &self.out)
            .field("encoder", &self.encoder)
            .field("failed", &self.failed)
            .field("signatures", &self.signatures)
            .field("max_signatures", &self.max_signatures)
            .field("for_signer", &self.for_signer)
            .field("tee", &self.tee)
            .finish_non_exhaustive()
    }
}

/// The encoder of a writer that began its manifest, see [`Writer::begin`].
/// A writer that did not is no writer of records yet: it fails, and
/// changes nothing.
fn begun(encoder: &mut Option<Encoder>) -> Result<&mut Encoder, Error> {
    encoder.as_mut().ok_or_else(Error::not_begun)
}

impl<W: Write> Writer<W> {
    /// A writer of a manifest to `out`. It writes nothing yet:
    /// [`Writer::begin`] starts the manifest with its root file object, or
    /// [`Writer::begin_signatures`] behind a signed part that the caller
    /// wrote. Before that the writer is configured, such as with
    /// [`Writer::set_max_signatures`], and writes nothing else: the calls
    /// that write fail with an error of the kind
    /// [`ErrorKind::InvalidArgument`].
    pub fn open(out: W) -> Writer<W> {
        Writer::from_parts(out, io::sink(), false, NoVerifier)
    }

    /// Starts the writer behind a signed part that the caller wrote to its
    /// output itself, byte for byte as the tee of a [`Reader`] got it: a
    /// signer that adds a signature to a manifest that another program
    /// wrote, or that was signed before, copies the signed part, then the
    /// signature objects it read, and adds its own. The writer writes
    /// signature objects and the trailer object only: [`Writer::write_file`]
    /// fails as after a signature object. It writes nothing here. It does
    /// not know how many records the signed part has, so its errors name no
    /// record. Its [`Writer::finish`] needs a signature object, as for a
    /// writer of [`Writer::open_with_tee`]: a writer behind a signed part is
    /// there to add one. Fails with an error of the kind
    /// [`ErrorKind::InvalidArgument`] for a writer that began already.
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
    /// let mut writer = Writer::open(copy);
    /// writer.begin_signatures()?;
    /// for signature in &signatures {
    ///     writer.write_signature(signature)?;
    /// }
    /// // A signer makes its signature over the copy up to here. This one
    /// // is a stand-in, which signs nothing.
    /// writer.write_signature(&SignatureObject::new("x-example"))?;
    /// let manifest = writer.finish()?;
    /// assert_eq!(Reader::open(&manifest[..]).filter(|o| matches!(o, Ok(Object::Signature(_)))).count(), 2);
    /// # Ok::<(), uapi16::Error>(())
    /// ```
    ///
    /// [`Reader`]: crate::Reader
    pub fn begin_signatures(&mut self) -> Result<(), Error> {
        self.begin_behind_signed_part()
    }
}

impl<W: Write, T: Write> Writer<W, T> {
    /// A writer of a manifest to `out`, as [`Writer::open`] makes one, that
    /// hands what it writes of the signed part to `tee`: the record of the
    /// root, which [`Writer::begin`] writes, and that of each file object as
    /// [`Writer::write_file`] writes it. The tee gets each record once it
    /// went out, whole, so it has all of the signed part before the first call
    /// of [`Writer::write_signature`]: a signer makes its signature over it
    /// then, and passes the signature object to that call. A record of a
    /// signature object or of the trailer is no part of the signed part, and
    /// the tee gets none of them.
    ///
    /// A tee that fails ends the writer as a write that fails does: the
    /// record went out all the same, and the tee missed it. The call that
    /// handed it the record fails with an error of the kind
    /// [`ErrorKind::Callback`], every later call with one of the kind
    /// [`ErrorKind::Ended`] that says so.
    ///
    /// A signer that is the tee is finished through [`Writer::tee_mut`]
    /// before the call of [`Writer::write_signature`]. One that has to be
    /// taken to be finished is taken out with [`std::mem::take`] where its
    /// type has a [`Default`]. A real signer signs the signed part itself,
    /// as fsmanifest does with CMS, see SIGNING in fsmanifest(1). Here the
    /// tee keeps the signed part, and a stand-in under the mechanism
    /// `x-example` puts its length where a signature would be, which vouches
    /// for nothing. Verifying a signature, and which keys to trust, is up to
    /// the caller.
    ///
    /// A writer with a tee writes for a signer, so [`Writer::finish`] fails
    /// with an error of the kind [`ErrorKind::Unsigned`] where no signature
    /// object was written: a signer that failed, or returned nothing, and an
    /// error path that falls through to the finish leave no manifest that
    /// passes for one that is not signed. A caller that tees for something
    /// else, such as for the hash of the signed part as an identifier, or
    /// that signs nothing after all, finishes with
    /// [`Writer::finish_unsigned`]:
    ///
    /// ```
    /// use uapi16::{FileObject, NameBuf, RootObject, SignatureObject, Writer};
    ///
    /// let mut writer = Writer::open_with_tee(Vec::new(), Vec::new());
    /// writer.begin(&RootObject::default())?;
    /// writer.write_file(&FileObject::new(NameBuf::new("a")?))?;
    /// let signed = std::mem::take(writer.tee_mut());
    /// assert_eq!(&signed, writer.get_ref());
    /// let mut signature = SignatureObject::new("x-example");
    /// signature.set_data(Some(format!("{} bytes", signed.len()).into_bytes()));
    /// writer.write_signature(&signature)?;
    /// writer.finish()?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn open_with_tee(out: W, tee: T) -> Writer<W, T> {
        Writer::from_parts(out, tee, true, NoVerifier)
    }

    /// The writer, with `verifier` to judge every signature object that
    /// [`Writer::write_signature`] is given from now on, before it is
    /// written: one of its mechanisms that it doesn't judge
    /// [`Verdict::Verified`] is refused with an error of the kind
    /// [`ErrorKind::NotVerified`], and so is one of another mechanism. A
    /// refused one is not written and doesn't count, and the writer goes on
    /// as if it had not been given it. A writer judges each signature object
    /// on its own: the verifier says [`Verdict::Verified`] for every one that
    /// holds with a key it trusts, unlike a verifier of a reader that needs
    /// several, see [`SignatureVerifier`]. A verifier that fails ends the
    /// writer, as a tee that fails does. [`Writer::verifier`] reaches it,
    /// such as to ask it why it refused one.
    ///
    /// A verifier that comes before [`Writer::begin`] takes the signed part
    /// from its first byte, as the tee does, after the tee. One that comes
    /// after takes none of it, and judges against what the tee took, which
    /// the caller hands it. A writer behind a signed part writes none, so
    /// [`Writer::begin_signatures`] is one of a writer without a verifier,
    /// whose verifier comes after it. A writer takes one verifier.
    ///
    /// A verifier of no mechanism, or of one that no signature object can
    /// have, verifies nothing: the next call of the writer fails with an
    /// error of the kind [`ErrorKind::InvalidArgument`], which ends the
    /// writer, as the first read of a reader with such a verifier does.
    ///
    /// [`SignatureVerifier`]: crate::SignatureVerifier
    /// [`Verdict::Verified`]: crate::Verdict::Verified
    pub fn with_verifier<V: Write + SignatureVerifier>(self, verifier: V) -> Writer<W, T, V> {
        // The writer asks the verifier for its mechanisms once, here.
        let (judging, refused) = match WriterVerifier::new(&verifier, self.encoder.is_none()) {
            Ok(judging) => (Some(judging), None),
            Err(e) => (None, Some(e)),
        };
        Writer {
            out: self.out,
            encoder: self.encoder,
            failed: self.failed,
            signatures: self.signatures,
            max_signatures: self.max_signatures,
            for_signer: self.for_signer,
            tee: self.tee,
            verifier,
            judging,
            refused,
            panicked: self.panicked,
        }
    }
}

impl<W: Write, T: Write, V> Writer<W, T, V> {
    /// What [`Writer::open_with_tee`] makes, for a signer where
    /// `for_signer` says so, see [`Writer::finish`]. The C API has its
    /// writer of records take its callback as the tee, whether it has one
    /// or not, and it writes for a signer only where it has one.
    #[cfg(feature = "capi")]
    pub(crate) fn open_with_tee_for(out: W, tee: T, for_signer: bool, verifier: V) -> Writer<W, T, V> {
        Writer::from_parts(out, tee, for_signer, verifier)
    }

    /// Takes `tee` as the tee of a writer of the C API, which writes for a
    /// signer then, see uapi16_writer_set_signed_part_fn(). The C API takes
    /// it before the writer began.
    #[cfg(feature = "capi")]
    pub(crate) fn set_tee_for_signer(&mut self, tee: T) {
        self.tee = tee;
        self.for_signer = true;
    }

    /// A writer to `out`, which hands the signed part to `tee`, for a signer
    /// where `for_signer` says so, with `verifier`, which it takes for none
    /// yet. It writes nothing yet.
    fn from_parts(out: W, tee: T, for_signer: bool, verifier: V) -> Writer<W, T, V> {
        Writer {
            out,
            encoder: None,
            failed: None,
            signatures: 0,
            max_signatures: crate::DEFAULT_MAX_SIGNATURES,
            for_signer,
            tee,
            verifier,
            judging: None,
            refused: None,
            panicked: false,
        }
    }

    /// Starts the manifest with the root file object `root`: writes its
    /// record, and hands it to the tee, see [`Writer::open_with_tee`]. A
    /// root that the writer refuses is not written, and the writer is as it
    /// was: it begins with another one. A write or a tee that fails ends
    /// the writer. Fails with an error of the kind
    /// [`ErrorKind::InvalidArgument`] for a writer that began already.
    pub fn begin(&mut self, root: &RootObject) -> Result<(), Error> {
        self.check_ended()?;
        self.check_new()?;
        let mut encoder = Encoder::encode_root(root)?;
        let written = self.calling_out(|writer| writer.write_out(&encoder.record, Some(ROOT_RECORD), true, None));
        encoder.clear_record();
        self.encoder = Some(encoder);
        written
    }

    /// What [`Writer::begin_signatures`] does, also for the writer of the C
    /// API, whose tee is its callback, which gets nothing: the writer writes
    /// nothing of the signed part.
    pub(crate) fn begin_behind_signed_part(&mut self) -> Result<(), Error> {
        self.check_ended()?;
        self.check_new()?;
        if self.judging.as_ref().is_some_and(WriterVerifier::takes_signed_part) {
            let message = "the verifier of the writer takes the signed part, which a writer behind one does not write";
            return Err(Error::new(ErrorKind::InvalidArgument, message.to_string()));
        }
        self.encoder = Some(Encoder::behind_signed_part());
        self.for_signer = true;
        Ok(())
    }

    /// Fails for a writer that began its manifest, which begins once. The
    /// C API asks it before it looks at the root of a call.
    pub(crate) fn check_new(&self) -> Result<(), Error> {
        if self.encoder.is_some() {
            let message = "the writer began its manifest, and begins once";
            return Err(Error::new(ErrorKind::InvalidArgument, message.to_string()));
        }
        Ok(())
    }

    /// Writes the file object `object`.
    pub fn write_file(&mut self, object: &FileObject) -> Result<(), Error> {
        let name = (!object.name().is_root()).then(|| object.name().as_str());
        self.send_record(|encoder| encoder.encode_file(object), true, name)
    }

    /// Writes a signature object. No file object can follow it: it would
    /// be one the signature does not cover.
    ///
    /// The writer writes [`DEFAULT_MAX_SIGNATURES`] of them at most, as a
    /// reader takes no more, see [`Writer::set_max_signatures`], and refuses
    /// one more with an error of the kind [`ErrorKind::TooManySignatures`].
    /// A refused object is not written and doesn't count, and the writer
    /// goes on as if it had not been given it: a file object can still
    /// follow, and the next record has the number this one would have had.
    ///
    /// [`DEFAULT_MAX_SIGNATURES`]: crate::DEFAULT_MAX_SIGNATURES
    pub fn write_signature(&mut self, signature: &SignatureObject) -> Result<(), Error> {
        self.write_signature_by(signature, WriterVerifier::judge)
    }

    /// What [`Writer::write_signature`] does, where `judge` judges the
    /// signature object for the verifier, which it is handed, for the
    /// writer of the C API, whose ops->verify judges the object of its
    /// caller, which it has in hand.
    #[cfg(feature = "capi")]
    pub(crate) fn write_signature_judged(
        &mut self,
        signature: &SignatureObject,
        judge: impl FnOnce(&mut V, &SignatureObject) -> Result<crate::Verdict, Error>,
    ) -> Result<(), Error> {
        self.write_signature_by(signature, |judging, verifier, signature, record| {
            judging.judge_with(verifier, signature, record, judge)
        })
    }

    /// What [`Writer::write_signature`] does, where `judge` judges the
    /// signature object as the verifier, if the writer has one, see
    /// [`WriterVerifier::judge`].
    fn write_signature_by(
        &mut self,
        signature: &SignatureObject,
        judge: impl FnOnce(&WriterVerifier<V>, &mut V, &SignatureObject, Option<u64>) -> Result<(), Untaken>,
    ) -> Result<(), Error> {
        self.check_ended()?;
        // The encoder is out of the writer while it puts the record
        // together, so that the writer can write it out, and goes back
        // whatever comes of that.
        let mut encoder = self.encoder.take().ok_or_else(Error::not_begun)?;
        let written = self.calling_out(|writer| writer.write_signature_with(&mut encoder, signature, judge));
        self.encoder = Some(encoder);
        written
    }

    /// What [`Writer::write_signature_by`] does with the encoder `encoder`.
    fn write_signature_with(
        &mut self,
        encoder: &mut Encoder,
        signature: &SignatureObject,
        judge: impl FnOnce(&WriterVerifier<V>, &mut V, &SignatureObject, Option<u64>) -> Result<(), Untaken>,
    ) -> Result<(), Error> {
        let record_number = encoder.next_record_number;
        encoder.put_signature_together(signature)?;
        if self.signatures >= self.max_signatures {
            encoder.clear_record();
            return Err(Error::too_many_written(self.max_signatures).in_record(record_number));
        }
        if let Some(judging) = &self.judging {
            let judged = judge(judging, &mut self.verifier, signature, record_number);
            if judged.is_err() {
                encoder.clear_record();
            }
            match judged {
                Ok(()) => {}
                Err(Untaken::Refused(e)) => return Err(e),
                Err(Untaken::Failed(e)) => {
                    self.failed = Some(FailedWrite::verifier(record_number, &e));
                    return Err(e);
                }
            }
        }
        let written = self.write_out(&encoder.record, record_number, false, None);
        encoder.clear_record();
        written?;
        encoder.commit_signature();
        self.signatures += 1;
        Ok(())
    }

    /// Takes `verifier`, a verifier of the C API, which judges as `judging`
    /// says, in place of the one that the writer was made with, which judged
    /// nothing, see [`Writer::open_with_tee_for`]. What the call is given
    /// comes before the state of the writer, as in C: `judging` has the
    /// mechanisms checked already. A writer takes one verifier, and none
    /// once it ended.
    #[cfg(feature = "capi")]
    pub(crate) fn set_c_verifier(&mut self, verifier: V, judging: WriterVerifier<V>) -> Result<(), Error> {
        self.check_ended()?;
        if self.judging.is_some() {
            let message = "the writer has a verifier, and takes one";
            return Err(Error::new(ErrorKind::InvalidArgument, message.to_string()));
        }
        self.verifier = verifier;
        self.judging = Some(judging);
        Ok(())
    }

    /// Whether the writer began its manifest, after which a verifier takes
    /// none of the signed part.
    #[cfg(feature = "capi")]
    pub(crate) fn has_begun(&self) -> bool {
        self.encoder.is_some()
    }

    /// Sets how many signature objects the writer writes at most,
    /// [`DEFAULT_MAX_SIGNATURES`] unless set, as a reader takes that many,
    /// see [`Reader::set_max_signatures`]. Fails with an error of the kind
    /// [`ErrorKind::InvalidArgument`] once a signature object was written,
    /// and with the error of the kind [`ErrorKind::Ended`] that every call
    /// fails with once a write ended the writer.
    ///
    /// [`DEFAULT_MAX_SIGNATURES`]: crate::DEFAULT_MAX_SIGNATURES
    /// [`Reader::set_max_signatures`]: crate::Reader::set_max_signatures
    pub fn set_max_signatures(&mut self, max: u64) -> Result<(), Error> {
        self.check_ended()?;
        if self.signatures > 0 {
            let message = "the writer wrote a signature object, and how many it writes is set before the first";
            return Err(Error::new(ErrorKind::InvalidArgument, message.to_string()));
        }
        self.max_signatures = max;
        Ok(())
    }

    /// Ends the manifest with the trailer object, flushes what it was
    /// written to and returns it.
    ///
    /// A writer for a signer, of [`Writer::open_with_tee`] or one that began
    /// with [`Writer::begin_signatures`], finishes only with a signature
    /// object: without one this fails with an error of the kind
    /// [`ErrorKind::Unsigned`], and writes no trailer, so that no reader
    /// takes what it wrote. [`Writer::finish_unsigned`] ends such a
    /// manifest without one. A writer that did not begin its manifest has
    /// nothing to finish, and fails with an error of the kind
    /// [`ErrorKind::InvalidArgument`].
    pub fn finish(mut self) -> Result<W, Error> {
        self.check_ended()?;
        begun(&mut self.encoder)?;
        if self.for_signer && self.signatures == 0 {
            return Err(Error::unsigned("wrote"));
        }
        self.write_trailer()
    }

    /// Ends the manifest with the trailer object and without a signature
    /// object, flushes and returns what it was written to, as
    /// [`Writer::finish`] does: also for a writer of
    /// [`Writer::open_with_tee`] or [`Writer::begin_signatures`], whose
    /// [`Writer::finish`] fails with an error of the kind
    /// [`ErrorKind::Unsigned`] without a signature object. Fails with an
    /// error of the kind [`ErrorKind::InvalidArgument`] where a signature
    /// object was written, and hands the writer back then, as it was, see
    /// [`FinishUnsignedError`]: that is no call to finish unsigned, and a
    /// signature that was written is not dropped. A finish that fails
    /// otherwise hands back none: by a write, on a writer that a write
    /// ended, and on a writer that never began, which fails with an error
    /// of the kind [`ErrorKind::InvalidArgument`] as well.
    ///
    /// [`FinishUnsignedError`]: crate::FinishUnsignedError
    pub fn finish_unsigned(mut self) -> Result<W, FinishUnsignedError<Writer<W, T, V>>> {
        if let Err(error) = self.check_ended() {
            return Err(FinishUnsignedError::new(error, None));
        }
        if self.encoder.is_none() {
            return Err(FinishUnsignedError::new(Error::not_begun(), None));
        }
        if let Err(error) = self.check_unsigned() {
            return Err(FinishUnsignedError::new(error, Some(self)));
        }
        self.write_trailer()
            .map_err(|error| FinishUnsignedError::new(error, None))
    }

    /// Fails where a signature object was written, which no finish without
    /// one drops.
    pub(crate) fn check_unsigned(&self) -> Result<(), Error> {
        if self.signatures > 0 {
            let message = "the writer wrote a signature object, and finishes with it";
            return Err(Error::new(ErrorKind::InvalidArgument, message.to_string()));
        }
        Ok(())
    }

    /// What the finishes do: writes the trailer object, and flushes and
    /// returns what the manifest was written to.
    fn write_trailer(mut self) -> Result<W, Error> {
        let record_number = begun(&mut self.encoder)?.next_record_number;
        self.send_record(Encoder::encode_trailer, false, None)?;
        self.out.flush().map_err(|e| Error::from(e).in_record(record_number))?;
        Ok(self.out)
    }

    /// The tee of the writer, see [`Writer::open_with_tee`], such as to
    /// finish a signer of the signed part before the first signature
    /// object.
    pub fn tee_mut(&mut self) -> &mut T {
        &mut self.tee
    }

    /// The verifier of the writer, see [`Writer::with_verifier`], such as
    /// to ask it why it refused a signature object.
    pub fn verifier(&self) -> &V {
        &self.verifier
    }

    /// The verifier of the writer, to change it, see
    /// [`Writer::with_verifier`].
    pub fn verifier_mut(&mut self) -> &mut V {
        &mut self.verifier
    }

    /// Fails where a write that failed ended the writer, or the tee that
    /// failed to take what it wrote, or a panic, see
    /// [`Writer::calling_out`], with the error every call fails with then,
    /// and with the error of a verifier that the writer can't take, see
    /// [`Writer::with_verifier`], the first time, after which the writer is
    /// ended as well. A writer that ended before keeps saying what ended
    /// it. The C API asks it before it looks at the object of a call.
    pub(crate) fn check_ended(&mut self) -> Result<(), Error> {
        if let Some(error) = self.refused.take() {
            if self.failed.is_none() {
                self.failed = Some(FailedWrite::refused(&error));
            }
            return Err(error);
        }
        if self.panicked {
            let message = "an earlier call panicked, and the writer accepts no further calls";
            return Err(Error::new(ErrorKind::Ended, message.to_string()));
        }
        match &self.failed {
            Some(failed) => Err(failed.error()),
            None => Ok(()),
        }
    }

    /// Runs `call`, which calls out to what the writer writes to, to its
    /// tee or to its verifier, any of which may panic. A panic that the
    /// caller catches leaves the writer ended, as std's BufWriter notes one
    /// in its `panicked`: the encoder may be out of the writer then, and
    /// what the writer wrote and what its tee took may not agree.
    fn calling_out<R>(&mut self, call: impl FnOnce(&mut Self) -> R) -> R {
        self.panicked = true;
        let returned = call(self);
        self.panicked = false;
        returned
    }

    /// The number of the record that is written next, counting from 0 for
    /// the root: the number a record that is refused would have had. The C
    /// API names that record in an error about an object that it refuses
    /// itself. A writer behind a signed part does not know it.
    #[cfg(feature = "capi")]
    pub(crate) fn next_record_number(&self) -> Option<u64> {
        self.encoder.as_ref().and_then(|encoder| encoder.next_record_number)
    }

    /// Fails for a writer that did not begin its manifest. The C API asks
    /// it before it looks at the object of a call.
    #[cfg(feature = "capi")]
    pub(crate) fn check_begun(&mut self) -> Result<(), Error> {
        begun(&mut self.encoder).map(|_| ())
    }

    /// What the manifest is written to. Every method writes its record to
    /// it before it returns, so it has the manifest up to the last record.
    /// Before the first signature object, that is what the signature
    /// objects sign. A signer takes it from the tee of
    /// [`Writer::open_with_tee`] instead, whose writer finishes only with a
    /// signature object.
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
    /// which is one of the signed part where `signed` says so, and that of
    /// the file object `name`, where it is one. After a write that failed
    /// the encoder is given nothing more.
    fn send_record(
        &mut self,
        encode: impl FnOnce(&mut Encoder) -> Result<(), Error>,
        signed: bool,
        name: Option<&str>,
    ) -> Result<(), Error> {
        self.check_ended()?;
        // As in write_signature(), the encoder is out of the writer
        // meanwhile.
        let mut encoder = self.encoder.take().ok_or_else(Error::not_begun)?;
        let record_number = encoder.next_record_number;
        let sent = self.calling_out(|writer| {
            encode(&mut encoder).and_then(|()| {
                let written = writer.write_out(&encoder.record, record_number, signed, name);
                encoder.clear_record();
                written
            })
        });
        self.encoder = Some(encoder);
        sent
    }

    /// Writes out the record `record` that the encoder put together, the
    /// one with the number `record_number`, where the writer knows it, in
    /// one write, and hands it to the tee where `signed` says that it is one
    /// of the signed part. A write that fails is the last one: the encoder
    /// has taken the record by then, and a part of it may be written. So is
    /// one that the tee fails to take. Their errors name the record, and its
    /// file object `name` where it is the record of one.
    fn write_out(
        &mut self,
        record: &[u8],
        record_number: Option<u64>,
        signed: bool,
        name: Option<&str>,
    ) -> Result<(), Error> {
        let about = |error: Error| {
            let error = error.in_record(record_number);
            match name {
                Some(name) => error.named(name),
                None => error,
            }
        };
        let written = self.out.write_all(record).map_err(|e| {
            self.failed = Some(FailedWrite::write(record_number, name, &e));
            about(Error::from(e))
        });
        let teed = match written {
            Ok(()) if signed => self.tee.write_all(record).map_err(|e| {
                self.failed = Some(FailedWrite::tee(record_number, name, &e));
                about(Error::callback(e))
            }),
            written => written,
        };
        // A verifier that came before the signed part takes it as well,
        // after the tee.
        match (teed, &self.judging) {
            (Ok(()), Some(judging)) if signed => judging.take(&mut self.verifier, record).map_err(|e| {
                self.failed = Some(FailedWrite::tee(record_number, name, &e));
                about(Error::callback(e))
            }),
            (teed, _) => teed,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoder::RECORD_CAPACITY;
    use crate::error::ManifestProblem;
    use crate::testing::{
        begun, begun_with_tee, behind, directory, everything, in_pairs, manifest, name, read_whole, record,
        recording_all, sequence, unordered_root, with_root, write_whole, FullTee, Log, Logging, Script, EMPTY, ROOT,
        SIGNATURE, TRAILER,
    };
    use crate::{ExtensionValue, InodeType, Object, Reader, Sha256, Sha256Context, MAX_RECORD_SIZE};
    use crate::{SignatureVerified, Verdict};
    use rustix::pipe::PipeFlags;
    use std::collections::BTreeMap;
    use std::fs::File;
    use std::io::Read;

    /// The signature object of `mechanism` with the data `data`, which a
    /// [`Script`] judges by.
    fn judged_by(mechanism: &str, data: &str) -> SignatureObject {
        let mut signature = SignatureObject::new(mechanism);
        signature.set_data(Some(data.as_bytes().to_vec()));
        signature
    }

    /// A verifier that needs two keys to sign, as a verifier of a reader
    /// may: the data "k1" and "k2" are good signatures by them. It says
    /// declined for the first, and verified for the one that completes
    /// them.
    #[derive(Debug, Default)]
    struct TwoKeys {
        signed: [bool; 2],
    }

    impl Write for TwoKeys {
        fn write(&mut self, piece: &[u8]) -> io::Result<usize> {
            Ok(piece.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl SignatureVerifier for TwoKeys {
        fn mechanisms(&self) -> Vec<String> {
            vec!["pkcs7".to_string()]
        }

        fn verify(&mut self, signature: &SignatureObject) -> io::Result<Verdict> {
            match signature.data() {
                Some(b"k1") => self.signed[0] = true,
                Some(b"k2") => self.signed[1] = true,
                _ => return Ok(Verdict::Bad),
            }
            Ok(match self.signed == [true; 2] {
                true => Verdict::Verified(SignatureVerified::assertion()),
                false => Verdict::Declined,
            })
        }
    }

    /// A writer with a verifier writes a signature object only where the
    /// verifier judged it verified: one it judged bad or declined, and one
    /// of another mechanism, which it never sees, are refused, not written
    /// and not counted, and the writer goes on as if it had not been given
    /// them. A verifier that comes later judges what comes later. One that
    /// came before the writer began takes the signed part from its first
    /// byte, after the tee, and one that came after takes none. A verifier
    /// that the writer can't take is refused at its next call, which ends
    /// the writer, and one that fails ends it as well.
    #[test]
    fn writers_check_what_they_are_given_to_sign() {
        let not_verified = |e: Error| assert_eq!(e.kind(), ErrorKind::NotVerified, "{}", e);
        let invalid = |e: Error| assert_eq!(e.kind(), ErrorKind::InvalidArgument, "{}", e);
        let mut writer = Writer::open_with_tee(Vec::new(), Vec::new()).with_verifier(Script::new(&["pkcs7"]));
        writer.begin(&unordered_root()).unwrap();
        writer.write_file(&FileObject::new(name("a"))).unwrap();
        let teed = writer.tee_mut().clone();
        assert_eq!(writer.verifier().signed, teed);
        let written = writer.get_ref().len();
        for (mechanism, data) in [("pkcs7", "bad"), ("pkcs7", "declined"), ("openpgp", "good")] {
            let e = writer.write_signature(&judged_by(mechanism, data)).unwrap_err();
            assert_eq!(
                (e.kind(), e.record_number()),
                (ErrorKind::NotVerified, Some(2)),
                "{}",
                e
            );
            // The error names the mechanisms of the verifier, and none of
            // the object.
            assert!(!e.to_string().contains("openpgp"), "{}", e);
        }
        assert_eq!(writer.get_ref().len(), written);
        writer.write_file(&FileObject::new(name("b"))).unwrap();
        let teed = writer.tee_mut().clone();
        assert_eq!(writer.verifier().signed, teed);
        writer.write_signature(&judged_by("pkcs7", "good")).unwrap();
        assert_eq!(writer.verifier().judged, ["pkcs7:bad", "pkcs7:declined", "pkcs7:good"]);
        let whole = read_whole(&writer.finish().unwrap()).unwrap();
        assert_eq!((whole.objects.len(), whole.signatures.len()), (2, 1));

        // A verifier that comes once the writer began takes none of the
        // signed part, and judges the signature objects that come after it,
        // as a second signer does. So does one behind a signed part, which
        // comes after begin_signatures().
        let mut writer = begun(Vec::new(), &unordered_root()).unwrap();
        writer.write_signature(&judged_by("pkcs7", "bad")).unwrap();
        let mut writer = writer.with_verifier(Script::new(&["pkcs7"]));
        not_verified(writer.write_signature(&judged_by("pkcs7", "bad")).unwrap_err());
        writer.write_signature(&judged_by("pkcs7", "good")).unwrap();
        assert!(writer.verifier().signed.is_empty());
        assert_eq!(read_whole(&writer.finish().unwrap()).unwrap().signatures.len(), 2);
        let mut writer = behind(Vec::new()).with_verifier(Script::new(&["pkcs7"]));
        writer.write_signature(&judged_by("pkcs7", "good")).unwrap();
        not_verified(writer.write_signature(&judged_by("pkcs7", "declined")).unwrap_err());

        // What it refused doesn't count for the finish of a writer for a
        // signer.
        let mut writer = Writer::open_with_tee(Vec::new(), io::sink()).with_verifier(Script::new(&["pkcs7"]));
        writer.begin(&unordered_root()).unwrap();
        not_verified(writer.write_signature(&judged_by("pkcs7", "bad")).unwrap_err());
        assert_eq!(writer.finish().unwrap_err().kind(), ErrorKind::Unsigned);

        // A verifier of no mechanism, or of one that no signature object
        // can have, takes nothing: the next call fails, and ends the writer.
        for mechanisms in [&[][..], &["pkcs7\u{fffe}"][..]] {
            let mut writer = Writer::open(Vec::new()).with_verifier(Script::new(mechanisms));
            invalid(writer.begin(&unordered_root()).unwrap_err());
            let e = writer.begin(&unordered_root()).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Ended, "{}", e);
            assert!(e.to_string().contains("an earlier call failed"), "{}", e);
            assert!(writer.get_ref().is_empty());
        }
        // That comes before the state of the writer: one that a tee ended
        // fails for the verifier first.
        let full = FullTee {
            room: 0,
            kind: io::ErrorKind::StorageFull,
        };
        let mut writer = Writer::open_with_tee(Vec::new(), full);
        assert_eq!(writer.begin(&unordered_root()).unwrap_err().kind(), ErrorKind::Callback);
        let mut writer = writer.with_verifier(Script::new(&[]));
        let e = writer.write_file(&FileObject::new(name("a"))).unwrap_err();
        assert!(e.to_string().contains("no mechanism"), "{}", e);
        invalid(e);
        assert_eq!(writer.finish().unwrap_err().kind(), ErrorKind::Ended);

        // A verifier that fails ends the writer, as a tee that fails does.
        let mut writer = begun(Vec::new(), &unordered_root())
            .unwrap()
            .with_verifier(Script::new(&["pkcs7"]));
        let e = writer.write_signature(&judged_by("pkcs7", "fail")).unwrap_err();
        assert_eq!((e.kind(), e.record_number()), (ErrorKind::Callback, Some(1)));
        let e = writer.write_file(&FileObject::new(name("a"))).unwrap_err();
        assert_eq!((e.kind(), e.record_number()), (ErrorKind::Ended, Some(1)));
        assert!(e.to_string().contains("judging a signature object failed"), "{}", e);

        // A writer judges each signature object on its own: a verifier
        // that needs several, as one of a reader may, has the writer refuse
        // the good ones before the last.
        let mut writer = begun(Vec::new(), &unordered_root())
            .unwrap()
            .with_verifier(TwoKeys::default());
        not_verified(writer.write_signature(&judged_by("pkcs7", "k1")).unwrap_err());
        writer.write_signature(&judged_by("pkcs7", "k2")).unwrap();
        assert_eq!(writer.verifier().signed, [true; 2]);
        assert_eq!(read_whole(&writer.finish().unwrap()).unwrap().signatures.len(), 1);
    }

    /// A writer hands each piece of the signed part to its tee first, and
    /// then the same piece to its verifier.
    #[test]
    fn writer_tee_before_verifier() {
        let log = Log::default();
        let mut writer = Writer::open_with_tee(Vec::new(), Logging("tee", log.clone()))
            .with_verifier(Logging("verifier", log.clone()));
        writer.begin(&RootObject::default()).unwrap();
        in_pairs(&log);
    }

    /// A verifier that the writer can't take, given to a writer that a
    /// write ended before, is what the next call fails with, and every call
    /// after it fails with what ended the writer first, as in C, where the
    /// verifier is refused at once.
    #[test]
    fn a_refused_verifier_keeps_what_ended_the_writer() {
        let mut full = Full {
            room: 0,
            taken: Vec::new(),
        };
        let mut writer = Writer::open(&mut full);
        assert_eq!(writer.begin(&unordered_root()).unwrap_err().kind(), ErrorKind::Io);
        let mut writer = writer.with_verifier(Script::new(&[]));
        let e = writer.write_file(&FileObject::new(name("a"))).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidArgument, "{}", e);
        let enospc = io::Error::from_raw_os_error(libc::ENOSPC);
        for _ in 0..2 {
            let e = writer.write_file(&FileObject::new(name("a"))).unwrap_err();
            let message = format!("manifest record 0: an earlier write failed: {}", enospc);
            assert_eq!(facts(&e), (ErrorKind::Ended, None, Some(0), message));
        }
    }

    /// A verifier whose verify panics.
    struct Panics;

    impl Write for Panics {
        fn write(&mut self, piece: &[u8]) -> io::Result<usize> {
            Ok(piece.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl SignatureVerifier for Panics {
        fn mechanisms(&self) -> Vec<String> {
            vec!["pkcs7".to_string()]
        }

        fn verify(&mut self, _: &SignatureObject) -> io::Result<Verdict> {
            panic!("the verifier panics");
        }
    }

    /// A tee that panics.
    struct PanickingTee;

    impl Write for PanickingTee {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            panic!("the tee panics");
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// A verifier or a tee that panics leaves the writer ended where the
    /// caller catches the panic: every later call fails with an error of
    /// the kind [`ErrorKind::Ended`], and the writer writes nothing more,
    /// no second root either.
    #[test]
    fn a_panic_ends_the_writer() {
        use std::panic::{catch_unwind, AssertUnwindSafe};

        let ended = |e: Error| assert_eq!(e.kind(), ErrorKind::Ended, "{}", e);
        let mut writer = Writer::open(Vec::new()).with_verifier(Panics);
        writer.begin(&unordered_root()).unwrap();
        let written = writer.get_ref().clone();
        let signature = SignatureObject::new("pkcs7");
        assert!(catch_unwind(AssertUnwindSafe(|| writer.write_signature(&signature))).is_err());
        ended(writer.write_signature(&signature).unwrap_err());
        ended(writer.write_file(&FileObject::new(name("a"))).unwrap_err());
        ended(writer.begin(&unordered_root()).unwrap_err());
        ended(writer.set_max_signatures(1).unwrap_err());
        assert_eq!(*writer.get_ref(), written);
        ended(writer.finish().unwrap_err());

        // The root went out before the tee panicked, and goes out once.
        let root = begun(Vec::new(), &unordered_root()).unwrap().get_ref().clone();
        let mut writer = Writer::open_with_tee(Vec::new(), PanickingTee);
        assert!(catch_unwind(AssertUnwindSafe(|| writer.begin(&unordered_root()))).is_err());
        ended(writer.begin(&unordered_root()).unwrap_err());
        assert_eq!(*writer.get_ref(), root);
        ended(Error::from(writer.finish_unsigned().unwrap_err()));
    }

    /// A writer writes nothing until it began: the calls that write fail
    /// before that, and change nothing, but for a finish, which is the end
    /// of a writer whatever it returns. The configuration comes before. A
    /// writer begins once, with a root, which goes to the tee as well, or
    /// behind a signed part, and a root it refuses leaves it as it was.
    #[test]
    fn a_writer_begins_once() {
        let invalid = |e: Error| assert_eq!(e.kind(), ErrorKind::InvalidArgument, "{}", e);
        let mut writer = Writer::open_with_tee(Vec::new(), Vec::new());
        invalid(writer.write_file(&FileObject::new(name("a"))).unwrap_err());
        invalid(writer.write_signature(&SignatureObject::new("pkcs7")).unwrap_err());
        writer.set_max_signatures(1).unwrap();
        assert!(writer.get_ref().is_empty() && writer.tee_mut().is_empty());
        // A root that is refused is not written.
        let mut refused = unordered_root();
        refused.inode_mut().set_uid(Some(u32::MAX));
        writer.begin(&refused).unwrap_err();
        assert!(writer.get_ref().is_empty() && writer.tee_mut().is_empty());
        writer.begin(&unordered_root()).unwrap();
        assert_eq!(writer.get_ref().len(), writer.tee_mut().len());
        assert!(!writer.get_ref().is_empty());
        invalid(writer.begin(&unordered_root()).unwrap_err());
        writer.write_file(&FileObject::new(name("a"))).unwrap();
        writer.write_signature(&SignatureObject::new("pkcs7")).unwrap();
        let e = writer.write_signature(&SignatureObject::new("openpgp")).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::TooManySignatures);
        let bytes = writer.finish().unwrap();
        assert_eq!(read_whole(&bytes).unwrap().signatures.len(), 1);

        // Behind a signed part, once, and not with a root after it.
        let mut writer = Writer::open(Vec::new());
        writer.begin_signatures().unwrap();
        invalid(writer.begin_signatures().unwrap_err());
        invalid(writer.begin(&unordered_root()).unwrap_err());
        let mut writer = Writer::open(Vec::new());
        writer.begin(&unordered_root()).unwrap();
        invalid(writer.begin_signatures().unwrap_err());

        // A finish of a writer that did not begin fails, and ends it.
        invalid(Writer::open(Vec::new()).finish().unwrap_err());
        let e = Writer::open(Vec::new()).finish_unsigned().unwrap_err();
        assert!(e.error().kind() == ErrorKind::InvalidArgument && e.into_inner().is_none());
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
        let mut writer = begun(Vec::new(), &root).unwrap();
        let before = writer.get_ref().len();
        let e = writer
            .write_file(&padded("a", MAX_RECORD_SIZE - frame + 1))
            .unwrap_err();
        assert_eq!(
            (e.kind(), e.record_number(), e.name()),
            (ErrorKind::TooLarge, Some(1), Some("a"))
        );
        assert_eq!(
            e.to_string(),
            format!("manifest record 1 (a): the record exceeds {} bytes", MAX_RECORD_SIZE)
        );
        assert_eq!(writer.get_ref().len(), before);
        assert!(writer.encoder.as_ref().unwrap().record.capacity() <= RECORD_CAPACITY);
        // A directory that is not written is not the directory of what
        // comes next.
        let mut large = padded("d", MAX_RECORD_SIZE);
        large.set_inode_type(InodeType::Directory);
        let e = writer.write_file(&large).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::TooLarge);
        let e = writer.write_file(&FileObject::new(name("d/x"))).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Manifest(ManifestProblem::Misplaced));
        // The largest one, which a reader takes.
        let largest = padded("a", MAX_RECORD_SIZE - frame);
        writer.write_file(&largest).unwrap();
        assert_eq!(writer.get_ref().len() - before, MAX_RECORD_SIZE);
        assert!(writer.encoder.as_ref().unwrap().record.capacity() <= RECORD_CAPACITY);
        let mut signature = SignatureObject::new("pkcs7");
        signature.data = Some(vec![0; MAX_RECORD_SIZE]);
        let e = writer.write_signature(&signature).unwrap_err();
        assert_eq!((e.kind(), e.record_number()), (ErrorKind::TooLarge, Some(2)));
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
        let e = begun(Vec::new(), &root).unwrap_err();
        assert_eq!((e.kind(), e.record_number()), (ErrorKind::TooLarge, Some(0)));
    }

    /// A writer writes 16 signature objects unless it is told otherwise,
    /// and refuses one more about the record it would have been, which is
    /// not written. It goes on as if it had not been given it: the next
    /// record has that number. How many it writes is set before the first
    /// one, and not on a writer that a write ended.
    #[test]
    fn signature_objects_past_the_most() {
        let mut writer = begun(Vec::new(), &unordered_root()).unwrap();
        writer.write_file(&FileObject::new(name("a"))).unwrap();
        for i in 0..16 {
            writer
                .write_signature(&SignatureObject::new(format!("x{}", i)))
                .unwrap();
        }
        let written = writer.get_ref().len();
        let e = writer.write_signature(&SignatureObject::new("pkcs7")).unwrap_err();
        assert_eq!((e.kind(), e.record_number()), (ErrorKind::TooManySignatures, Some(18)));
        assert_eq!(
            e.to_string(),
            "manifest record 18: the writer writes no more signature objects than 16"
        );
        assert_eq!(writer.get_ref().len(), written);
        let e = writer.set_max_signatures(17).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidArgument);
        let bytes = writer.finish().unwrap();
        // What it wrote a reader takes: 16 signature objects.
        assert_eq!(read_whole(&bytes).unwrap().signatures.len(), 16);
        assert!(bytes.ends_with(&sequence(&[TRAILER])));

        // One refused for the most, as one refused for being too large,
        // moves neither the stage nor the numbers of the records: a file
        // object still follows it, and the record of the next one has the
        // number it would have had.
        let mut writer = begun(Vec::new(), &unordered_root()).unwrap();
        writer.set_max_signatures(0).unwrap();
        writer.set_max_signatures(1).unwrap();
        writer.set_max_signatures(0).unwrap();
        let e = writer.write_signature(&SignatureObject::new("pkcs7")).unwrap_err();
        assert_eq!((e.kind(), e.record_number()), (ErrorKind::TooManySignatures, Some(1)));
        writer.write_file(&FileObject::new(name("a"))).unwrap();
        let mut large = SignatureObject::new("pkcs7");
        large.data = Some(vec![0; MAX_RECORD_SIZE]);
        assert_eq!(writer.write_signature(&large).unwrap_err().record_number(), Some(2));
        assert_eq!(writer.finish().unwrap(), manifest(&[r#"{"name":"a"}"#]));

        // A writer behind a signed part names no record, and takes as many.
        let mut writer = behind(Vec::new());
        writer.set_max_signatures(1).unwrap();
        writer.write_signature(&SignatureObject::new("pkcs7")).unwrap();
        let e = writer.write_signature(&SignatureObject::new("openpgp")).unwrap_err();
        assert_eq!((e.kind(), e.record_number()), (ErrorKind::TooManySignatures, None));
        assert_eq!(e.to_string(), "the writer writes no more signature objects than 1");

        // A writer that a write ended takes no setting either.
        let out = FullTee {
            room: 0,
            kind: io::ErrorKind::Other,
        };
        let mut writer = behind(out);
        assert_eq!(
            writer
                .write_signature(&SignatureObject::new("pkcs7"))
                .unwrap_err()
                .kind(),
            ErrorKind::Io
        );
        assert_eq!(writer.set_max_signatures(1).unwrap_err().kind(), ErrorKind::Ended);
    }

    /// A writer with a tee, and one behind a signed part, write for a
    /// signer and finish only with a signature object: without one finish()
    /// fails and writes no trailer. finish_unsigned() writes it, and after a
    /// signature object fails, changes nothing and hands the writer back,
    /// whose finish() writes the trailer. A writer without a tee finishes
    /// as it did. One that a write ended says so, and hands back no writer.
    /// A signature object that was refused doesn't count.
    #[test]
    fn finishes_only_with_a_signature() {
        let root = unordered_root();
        let mut out = Vec::new();
        let writer = begun_with_tee(&mut out, &root, io::sink()).unwrap();
        let e = writer.finish().unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Unsigned);
        assert_eq!(
            e.to_string(),
            "the signed part went to a signer, and the writer wrote no signature object"
        );
        assert_eq!(out, sequence(&[ROOT]));
        let writer = begun_with_tee(Vec::new(), &root, Vec::new()).unwrap();
        assert_eq!(writer.finish_unsigned().unwrap(), sequence(&[ROOT, TRAILER]));
        assert_eq!(
            begun(Vec::new(), &root).unwrap().finish().unwrap(),
            sequence(&[ROOT, TRAILER])
        );

        let mut writer = begun_with_tee(Vec::new(), &root, Vec::new()).unwrap();
        writer.write_signature(&SignatureObject::new("pkcs7")).unwrap();
        let e = writer.finish_unsigned().unwrap_err();
        assert_eq!(e.error().kind(), ErrorKind::InvalidArgument);
        assert_eq!(
            e.to_string(),
            "the writer wrote a signature object, and finishes with it"
        );
        let writer = e.into_inner().unwrap();
        let pkcs7 = r#"{"mechanism":"pkcs7","mediaType":"application/vnd.uapi.16.signature"}"#;
        assert_eq!(writer.finish().unwrap(), sequence(&[ROOT, pkcs7, TRAILER]));

        // Behind a signed part as well.
        let writer = behind(Vec::new());
        assert_eq!(writer.finish().unwrap_err().kind(), ErrorKind::Unsigned);
        let writer = behind(Vec::new());
        assert_eq!(writer.finish_unsigned().unwrap(), sequence(&[TRAILER]));

        // One that was refused doesn't count.
        let mut writer = behind(Vec::new());
        writer.set_max_signatures(0).unwrap();
        let refused = writer.write_signature(&SignatureObject::new("pkcs7")).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::TooManySignatures);
        assert_eq!(writer.finish().unwrap_err().kind(), ErrorKind::Unsigned);

        // A writer that a write ended finishes neither way.
        let full = || FullTee {
            room: 0,
            kind: io::ErrorKind::Other,
        };
        let mut writer = behind(full());
        assert!(writer.write_signature(&SignatureObject::new("pkcs7")).is_err());
        assert_eq!(writer.finish().unwrap_err().kind(), ErrorKind::Ended);
        let mut writer = behind(full());
        assert!(writer.write_signature(&SignatureObject::new("pkcs7")).is_err());
        let e = writer.finish_unsigned().unwrap_err();
        assert_eq!(e.error().kind(), ErrorKind::Ended);
        assert!(e.into_inner().is_none());
    }

    /// What was written so far is there to be signed: the signature
    /// objects sign what comes before the first of them.
    #[test]
    fn what_was_written_can_be_signed() {
        let mut writer = begun(Vec::new(), &RootObject::default()).unwrap();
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
        assert_eq!(reader.into_parts().1.finish(), hash);
        assert_eq!(Sha256::digest(&bytes[..signed]), hash);
    }

    /// What the writer writes to is lent out as it is, with every record
    /// written so far in it.
    #[test]
    fn lends_out_what_it_writes_to() {
        let mut writer = begun(Vec::new(), &unordered_root()).unwrap();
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
            let mut writer = begun_with_tee(Vec::new(), &RootObject::default(), Vec::new()).unwrap();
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
        // The extension fields of the first signature object survive the
        // copy: the reader keeps them and the writer writes them.
        let extended = concat!(
            r#"{"data":"AAAA","mechanism":"pkcs7","mediaType":"application/vnd.uapi.16.signature","#,
            r#""xSigner":{"b":1,"a":[1.0]}}"#
        );
        let signatures = [&sequence(&[SIGNATURE])[..], &sequence(&[extended])[..], &[]];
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
            let mut writer = behind(copy);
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
                assert_eq!(*got[0], read[0]);
            }
            if signature == &sequence(&[extended])[..] {
                let kept = got[0].extension_value("xSigner").map(ExtensionValue::as_str);
                assert_eq!(kept, Some(r#"{"b":1,"a":[1.0]}"#));
                assert!(copied.windows(signature.len()).any(|bytes| bytes == signature));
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
        let mut writer = behind(Vec::new());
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
        let mut writer = behind(out);
        let e = writer.write_signature(&SignatureObject::new("pkcs7")).unwrap_err();
        assert_eq!((e.kind(), e.record_number()), (ErrorKind::Io, None));
        let first = io::Error::from(io::ErrorKind::Other);
        let ended = (
            ErrorKind::Ended,
            None,
            None,
            format!("an earlier write failed: {}", first),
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
            let e = begun_with_tee(Vec::new(), &unordered_root(), tee).unwrap_err();
            assert_eq!((e.kind(), e.record_number()), (ErrorKind::Callback, Some(0)));
            let tee = FullTee { room: root.len(), kind };
            let mut writer = begun_with_tee(Vec::new(), &unordered_root(), tee).unwrap();
            let e = writer.write_file(&FileObject::new(name("a"))).unwrap_err();
            assert_eq!(
                (e.kind(), e.record_number(), e.name()),
                (ErrorKind::Callback, Some(1), Some("a"))
            );
            assert_eq!(e.io_error().map(io::Error::kind), Some(io::ErrorKind::Other));
            assert_eq!(*writer.get_ref(), sequence(&[ROOT, r#"{"name":"a"}"#]));
            let later = [
                writer.write_file(&FileObject::new(name("b"))).unwrap_err(),
                writer.write_signature(&SignatureObject::new("pkcs7")).unwrap_err(),
                writer.finish().map(drop).unwrap_err(),
            ];
            for e in later {
                assert_eq!(
                    (e.kind(), e.record_number(), e.name()),
                    (ErrorKind::Ended, Some(1), Some("a"))
                );
                assert!(e.io_error().is_none());
                let failed = "manifest record 1 (a): the record went out, and handing it over failed earlier: ";
                assert!(e.to_string().starts_with(failed), "{}", e);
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
        let mut writer = begun(&mut calls, &root).unwrap();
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
        // it wrote and its file object.
        for (fail_at, record_number, named) in [(0, 0, None), (1, 1, Some("a"))] {
            let mut calls = Calls {
                fail_at: Some(fail_at),
                ..Calls::default()
            };
            let e = begun(&mut calls, &RootObject::default())
                .and_then(|mut writer| writer.write_file(&FileObject::new(name("a"))))
                .unwrap_err();
            assert_eq!(
                (e.kind(), e.record_number(), e.name()),
                (ErrorKind::Io, Some(record_number), named)
            );
            assert_eq!(e.io_error().and_then(io::Error::raw_os_error), Some(libc::ENOSPC));
        }
    }

    /// What the tests compare of an error of a writer: its kind, the errno
    /// of its I/O error, the number of its record and what it says.
    fn facts(error: &Error) -> (ErrorKind, Option<i32>, Option<u64>, String) {
        (
            error.kind(),
            error.io_error().and_then(io::Error::raw_os_error),
            error.record_number(),
            error.to_string(),
        )
    }

    /// Makes every later call on `writer`, whose write of the record
    /// `record_number` of the file object `again` failed with `first`:
    /// write_file() with `again`, write_signature() and finish(). Each fails
    /// with an error of the kind Ended about that record and object, which
    /// says what the write failed with.
    fn later_calls_fail<W: Write>(mut writer: Writer<W>, again: &FileObject, record_number: u64, first: &io::Error) {
        let ended = (
            ErrorKind::Ended,
            None,
            Some(record_number),
            format!(
                "manifest record {} ({}): an earlier write failed: {}",
                record_number,
                again.name().as_str(),
                first
            ),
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
        let mut writer = begun(write_end, &RootObject::default()).unwrap();
        // File objects until the pipe is full. It takes each of their
        // records whole or not at all.
        let small = |number: u64| FileObject::new(name(&format!("{:08}", number)));
        let (failed, e) = (1..=Pipe::MORE_THAN_FITS as u64)
            .find_map(|number| writer.write_file(&small(number)).err().map(|e| (number, e)))
            .unwrap();
        let eagain = io::Error::from_raw_os_error(libc::EAGAIN);
        let message = format!(
            "manifest record {} ({}): {}",
            failed,
            small(failed).name().as_str(),
            eagain
        );
        assert_eq!(facts(&e), (ErrorKind::Io, Some(libc::EAGAIN), Some(failed), message));
        // The pipe is empty again, and has room for the record.
        pipe.drain();
        later_calls_fail(writer, &small(failed), failed, &eagain);
        // None of them wrote anything. A reader finds every file object
        // before the one that was not written, and no trailer.
        assert_eq!(pipe.drain(), 0);
        let mut reader = with_root(&pipe.read[..]).unwrap();
        for number in 1..failed {
            assert!(matches!(
                reader.next(),
                Some(Ok(Object::File(object))) if object.unverified().name() == small(number).name()
            ));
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
        let mut writer = begun(write_end, &root).unwrap();
        let eagain = io::Error::from_raw_os_error(libc::EAGAIN);
        let e = writer.write_file(&large).unwrap_err();
        let message = format!("manifest record 1 (large): {}", eagain);
        assert_eq!(facts(&e), (ErrorKind::Io, Some(libc::EAGAIN), Some(1), message));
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
        let mut writer = begun(&mut full, &unordered_root()).unwrap();
        writer.write_file(&FileObject::new(name("a"))).unwrap();
        let b = FileObject::new(name("b"));
        let enospc = io::Error::from_raw_os_error(libc::ENOSPC);
        let e = writer.write_file(&b).unwrap_err();
        let message = format!("manifest record 2 (b): {}", enospc);
        assert_eq!(facts(&e), (ErrorKind::Io, Some(libc::ENOSPC), Some(2), message));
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
