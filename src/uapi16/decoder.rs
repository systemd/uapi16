// SPDX-License-Identifier: LGPL-2.1-or-later
//! Reading a manifest record by record.

use std::fmt;
use std::io::{self, BufRead, Write};

use crate::error::{Error, ManifestProblem};
use crate::object::{FileObject, InheritedWindow, InodeType, RootObject, SignatureObject, ValidityWindow};
use crate::record_decoder::{DecodedObject, RecordDecoder, Subject, ROOT_RECORD};
use crate::sequence::SequenceCheck;
use crate::strict::is_whitespace;
use crate::{Name, MAX_RECORD_SIZE, RECORD_END, RECORD_SEPARATOR};

/// The most bytes a record has behind its record separator, which counts
/// as a part of the record.
const MAX_RECORD_TEXT_SIZE: usize = MAX_RECORD_SIZE - size_of_val(&RECORD_SEPARATOR);
/// The most the read of one record takes from the input: the bytes of a
/// record as large as a record can be behind its separator, and the
/// separator behind them.
const READ_LIMIT: usize = MAX_RECORD_TEXT_SIZE + size_of_val(&RECORD_SEPARATOR);
/// The byte no record may have.
const NUL: u8 = 0;

/// Where the read of a record ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RecordEnd {
    /// At a record separator, where the next record starts.
    Separator,
    /// At the end of the input.
    Input,
    /// At [`READ_LIMIT`], without a separator: the record is too large.
    Limit,
}

/// What [`RecordSplitter::next_record`] has.
enum NextRecord<'a> {
    /// The text of the next record that is more than whitespace.
    Text(&'a str),
    /// Nothing yet: the next record goes on in input that was not fed.
    Input,
    /// Nothing: the input ended.
    End,
}

/// Hands the record `record` of the signed part of a manifest to `tee`: its
/// record separator, which `record` does not have, and its bytes as they
/// are, with the whitespace around its text. A record of whitespace alone,
/// which a manifest that is cut short can end in, is its separator and
/// that whitespace.
fn tee_record(tee: &mut impl Write, record: &[u8]) -> Result<(), Error> {
    tee.write_all(&[RECORD_SEPARATOR]).map_err(Error::callback)?;
    tee.write_all(record).map_err(Error::callback)
}

/// Splits the input into the records of a JSON text sequence as it is
/// fed: each one starts with a record separator and goes up to the next
/// one. It holds one record without its separator, at most
/// [`MAX_RECORD_TEXT_SIZE`] bytes, and takes no more of the input for it than
/// [`READ_LIMIT`].
#[derive(Default)]
struct RecordSplitter {
    /// The record being read, or the one handed out last, without its
    /// separators. A record too large is kept up to the limit.
    record: Vec<u8>,
    /// How many bytes of the input the read of the record took, its
    /// separator included.
    taken: usize,
    /// Where the read of the record ended, once it did.
    end: Option<RecordEnd>,
    /// Whether the record was handed out, so that the next one is read.
    handed_out: bool,
    /// Whether the input ended.
    input_ended: bool,
    /// How many bytes of the input went into the records read so far.
    pos: u64,
}

impl RecordSplitter {
    /// Takes bytes from the start of `input` into the record being read,
    /// up to the separator behind it, and no more than [`READ_LIMIT`] for
    /// the record. Returns how many it took. Once the read ended it takes
    /// none, until the record was handed out and the next read started.
    #[inline]
    fn feed(&mut self, input: &[u8]) -> usize {
        if self.end.is_some() {
            return 0;
        }
        let window = &input[..input.len().min(READ_LIMIT - self.taken)];
        // Reading a slice does no I/O and cannot fail. The search is the
        // one BufRead::skip_until() does in a BufReader.
        let mut rest = window;
        let took = rest.skip_until(RECORD_SEPARATOR).unwrap_or_default();
        let separated = window[..took].last() == Some(&RECORD_SEPARATOR);
        // The separator is not kept, and neither is the byte of a record
        // too large that reaches the limit.
        let kept = took - usize::from(separated);
        let kept = &window[..kept.min(MAX_RECORD_TEXT_SIZE - self.record.len())];
        // The buffer grows the way a Vec grows, but not beyond the largest
        // record.
        let len = self.record.len() + kept.len();
        if len > self.record.capacity() {
            let capacity = (2 * self.record.capacity()).max(len).min(MAX_RECORD_TEXT_SIZE);
            self.record.reserve_exact(capacity - self.record.len());
        }
        self.record.extend_from_slice(kept);
        self.taken += took;
        if separated {
            self.end = Some(RecordEnd::Separator);
        } else if self.taken == READ_LIMIT {
            self.end = Some(RecordEnd::Limit);
        }
        took
    }

    /// Notes that the input ended: the read of the record ends there, and
    /// so does every read after it.
    #[inline]
    fn end_input(&mut self) {
        self.input_ended = true;
        self.end.get_or_insert(RecordEnd::Input);
    }

    /// Starts the read of the next record.
    #[inline]
    fn restart(&mut self) {
        self.record.clear();
        self.taken = 0;
        self.end = self.input_ended.then_some(RecordEnd::Input);
    }

    /// Moves on to the read of the next record once the record read last
    /// was handed out.
    #[inline]
    fn advance(&mut self) {
        if std::mem::take(&mut self.handed_out) {
            self.restart();
        }
    }

    /// Whether the record being read goes on in input that was not fed
    /// yet.
    #[inline]
    fn wants_input(&self) -> bool {
        self.end.is_none()
    }

    /// Whether the record that was handed out last, which holds the
    /// trailer object, is the end of the input: nothing comes behind the
    /// object but whitespace up to the newline that ends the record.
    fn ends_with_trailer(&self) -> bool {
        // The record was read as JSON, so behind the object there is only
        // JSON's whitespace, which is ASCII whitespace.
        let behind = &self.record[self.record.trim_ascii_end().len()..];
        let newline = behind.iter().position(|&b| b == RECORD_END);
        self.end == Some(RecordEnd::Input) && newline.is_none_or(|at| at + 1 == behind.len())
    }

    /// The next record, which is more than whitespace, once it was read up
    /// to its end. Its text stays as it is until the next call. A record of
    /// nothing but whitespace that a record separator follows is empty,
    /// which the specification forbids. One that the input ends in is the
    /// end of a manifest that is cut short, and goes to `tee` where
    /// `in_signed_part` says that it is in the signed part.
    #[inline]
    fn next_record(&mut self, in_signed_part: bool, tee: &mut impl Write) -> Result<NextRecord<'_>, Error> {
        self.advance();
        if self.wants_input() {
            return Ok(NextRecord::Input);
        }
        loop {
            let Some(end) = self.end else {
                return Ok(NextRecord::Input);
            };
            let start = self.pos;
            self.pos += self.taken as u64;
            // Nothing may come before the first separator.
            if start == 0 {
                if self.taken == 0 {
                    return Ok(NextRecord::End);
                }
                if let Some(&first) = self.record.first() {
                    return Err(Error::manifest(
                        ManifestProblem::NoRecordSeparator,
                        format!(
                            "the record does not start with a record separator but with byte 0x{:02x}",
                            first
                        ),
                    ));
                }
                self.restart();
                continue;
            }
            if self.taken == 0 {
                return Ok(NextRecord::End);
            }
            if end == RecordEnd::Limit {
                return Err(Error::record_too_large(None));
            }
            if self.record.contains(&NUL) {
                return Err(Error::manifest(
                    ManifestProblem::NulByte,
                    "the record contains a NUL byte".into(),
                ));
            }
            // Only JSON's whitespace counts as empty.
            if !self.record.iter().all(|&b| is_whitespace(b)) {
                self.handed_out = true;
                return match std::str::from_utf8(&self.record) {
                    Ok(text) => Ok(NextRecord::Text(text)),
                    Err(_) => Err(Error::manifest(
                        ManifestProblem::NotUtf8,
                        "the record is not UTF-8".into(),
                    )),
                };
            }
            if end == RecordEnd::Separator {
                return Err(Error::manifest(
                    ManifestProblem::EmptyRecord,
                    "the record is empty".into(),
                ));
            }
            // The input ends in whitespace behind a record separator, as a
            // manifest that is cut short can. Its bytes go to the tee up to
            // the end all the same.
            if in_signed_part {
                tee_record(tee, &self.record)?;
            }
            self.restart();
        }
    }
}

impl fmt::Debug for RecordSplitter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordSplitter")
            .field(
                "record",
                &format_args!("{}/{}", self.record.len(), self.record.capacity()),
            )
            .field("taken", &self.taken)
            .field("end", &self.end)
            .field("handed_out", &self.handed_out)
            .field("input_ended", &self.input_ended)
            .field("pos", &self.pos)
            .finish()
    }
}

/// How far a decoder has got in the manifest.
#[derive(Debug)]
enum Stage {
    /// The root file object comes.
    Root,
    /// File objects come, each checked against the ones before it.
    Files(SequenceCheck),
    /// A signature object was read. File objects cannot follow.
    Signatures,
    /// The manifest is decoded to its end, or decoding it failed.
    Done,
}

/// What a [`Decoder`] has for its caller next.
///
/// [`Step::Input`] asks for more of the manifest, [`Step::End`] says that
/// there is nothing more, and the other steps hand something out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// More of the manifest: [`Decoder::feed`] takes it, and
    /// [`Decoder::feed_end`] says that the input ended.
    Input,
    /// The root file object. It comes first, once.
    Root(Box<RootObject>),
    /// A file object.
    File(Box<FileObject>),
    /// A signature object. It comes after the last file object.
    Signature(SignatureObject),
    /// The end of the manifest, after its trailer object. Once
    /// [`Decoder::process`] returned an error, it returns this as well.
    End,
}

/// Reads a manifest from the bytes it is fed, and does no I/O itself.
///
/// [`Decoder::process`] says what comes next. [`Step::Input`] asks for more
/// of the manifest: [`Decoder::feed`] takes the bytes that come next, and
/// [`Decoder::feed_end`] says that there are no more. [`Step::Root`] is the
/// root file object, [`Step::File`] and [`Step::Signature`] each object
/// after it, and [`Step::End`] the end of the manifest.
///
/// [`Decoder::process`] hands the signed part of the manifest to the tee it
/// is given, see [`Reader::open_with_tee`]: each record of it once it took
/// the record, with its record separator, those of objects of other media
/// types as well. The tee gets none of it twice, and nothing after it.
///
/// A record ends where the next one starts, so an object comes once the
/// separator of the record after it was fed, or [`Decoder::feed_end`] was
/// called. Nothing may follow the trailer object, so [`Step::End`] comes
/// only after [`Decoder::feed_end`]. [`Decoder::process`] reads a whole
/// record, of up to [`MAX_RECORD_SIZE`] bytes with its record separator, in
/// one call.
///
/// A decoder checks and fills in what a [`Reader`] does, which is a
/// decoder fed from a [`Read`]. It takes the bytes of one record at a time,
/// up to the record separator behind it, and keeps one record without its
/// separator and the name of the last file object in memory: less than
/// [`MAX_RECORD_SIZE`] and at most [`Name::MAX_LEN`](crate::Name::MAX_LEN)
/// bytes, in whatever pieces the manifest comes. Besides those it keeps a
/// [`ValidityStack`]: a window and the length of a name for each directory
/// the last object is in that has a window of its own or is revoked.
///
/// [`Read`]: std::io::Read
/// [`Reader`]: crate::Reader
/// [`Reader::open_with_tee`]: crate::Reader::open_with_tee
#[derive(Debug)]
pub(crate) struct Decoder {
    splitter: RecordSplitter,
    /// The number of the record that is read next.
    next_record_number: u64,
    /// The number of the record the object handed out last came from.
    last_record_number: u64,
    /// The number of the record of the trailer object, once it was read.
    trailer_record_number: Option<u64>,
    stage: Stage,
    /// Whether the signed part goes on: no signature object and no trailer
    /// object was read yet.
    in_signed_part: bool,
    /// The windows of validity that the file objects inherit.
    windows: ValidityStack,
}

/// The windows of validity that the file objects of a manifest inherit,
/// see [`InheritedWindow`]: that of the root, and those of the directories
/// they are in. The file objects are in tree order, so the directories
/// more objects can be in are the ones the last object is in, and the last
/// object itself. Only those with a window of their own or that are revoked
/// are kept, each with the window the objects in it inherit, and with the
/// length of its name: the name of the last object starts with it, which
/// [`SequenceCheck`] keeps. So no name is copied, and there is one entry at
/// most for each level of the last name. In a manifest that is not complete
/// and declares no order, an object can be below a directory that is listed
/// without being among the objects that follow it right away, which the
/// check of the sequence doesn't find. It inherits neither the window nor
/// the revocation of that directory then.
#[derive(Debug, Default)]
struct ValidityStack {
    root: InheritedWindow,
    directories: Vec<(u16, InheritedWindow)>,
}

impl ValidityStack {
    /// The windows of a manifest whose root file object has the window
    /// `window`.
    fn from_root(window: ValidityWindow) -> ValidityStack {
        ValidityStack {
            root: InheritedWindow::from_root(window),
            directories: Vec::new(),
        }
    }

    /// The window that `object`, the file object that comes after the one
    /// named `last`, inherits. A directory with a window of its own, or one
    /// that is revoked, is kept for the objects in it.
    fn admit(&mut self, last: &str, object: &FileObject) -> InheritedWindow {
        let name = object.name().as_str();
        // A directory that is kept has a name that `last` starts with, so
        // the object is in it where the two names agree that far and a
        // separator follows in the name of the object.
        let common = last.bytes().zip(name.bytes()).take_while(|(a, b)| a == b).count();
        let is_in = |len: u16| {
            let len = usize::from(len);
            len <= common && name.as_bytes().get(len) == Some(&b'/')
        };
        while self.directories.last().is_some_and(|&(len, _)| !is_in(len)) {
            self.directories.pop();
        }
        let inherited = self.directories.last().map_or(self.root, |&(_, window)| window);
        let own = object.validity_window();
        if object.inode_type() == InodeType::Directory && !own.is_open() {
            // A name is at most Name::MAX_LEN bytes long, which fits.
            let len = u16::try_from(name.len()).unwrap_or(u16::MAX);
            self.directories.push((len, inherited.within(len, own)));
        }
        inherited
    }
}

impl Decoder {
    /// A decoder at the start of a manifest.
    pub(crate) fn new() -> Decoder {
        Decoder {
            splitter: RecordSplitter::default(),
            next_record_number: ROOT_RECORD,
            last_record_number: ROOT_RECORD,
            trailer_record_number: None,
            stage: Stage::Root,
            in_signed_part: true,
            windows: ValidityStack::default(),
        }
    }

    /// Takes bytes from the start of `input`, after [`Step::Input`], up to
    /// the end of the record it reads. It takes one at least where `input`
    /// has any, and returns how many it took. The others are for a later
    /// call, after the next step.
    #[inline]
    #[must_use]
    pub(crate) fn feed(&mut self, input: &[u8]) -> usize {
        self.splitter.feed(input)
    }

    /// Says that the input ended, after [`Step::Input`].
    #[inline]
    pub(crate) fn feed_end(&mut self) {
        self.splitter.end_input();
    }

    /// What comes next. What it takes of the signed part goes to `tee`.
    /// Once it returned an error, it returns [`Step::End`].
    #[inline]
    pub(crate) fn process(&mut self, tee: &mut impl Write) -> Result<Step, Error> {
        let step = match self.stage {
            Stage::Root => self.root(tee),
            Stage::Files(_) | Stage::Signatures => self.object(tee),
            Stage::Done => return Ok(Step::End),
        };
        if matches!(step, Ok(Step::End) | Err(_)) {
            self.stage = Stage::Done;
        }
        step
    }

    /// The number of the record the object handed out last came from. The
    /// record of the root file object is number 0.
    pub(crate) fn record_number(&self) -> u64 {
        self.last_record_number
    }

    /// The number of the record of the trailer object, once
    /// [`Decoder::process`] read it and returned [`Step::End`]: the record
    /// an error about the end of the manifest is about.
    pub(crate) fn trailer_record_number(&self) -> Option<u64> {
        self.trailer_record_number
    }

    /// An error `error` of the input the manifest is read from, as an error
    /// about the record the decoder reads.
    pub(crate) fn input_error(&self, error: io::Error) -> Error {
        Error::from(error).in_record(self.next_record_number)
    }

    /// Reads the root file object.
    fn root(&mut self, tee: &mut impl Write) -> Result<Step, Error> {
        let next = self.splitter.next_record(self.in_signed_part, tee);
        let text = match next.map_err(|e| e.in_record(ROOT_RECORD))? {
            NextRecord::Input => return Ok(Step::Input),
            NextRecord::End => {
                return Err(Error::manifest(
                    ManifestProblem::NoObjects,
                    "manifest contains no objects".into(),
                ))
            }
            NextRecord::Text(text) => text,
        };
        let mut root = RecordDecoder::root(text)?;
        let features = root.features();
        let sequence_check = SequenceCheck::new(features, root.order, root.complete);
        sequence_check
            .check_root_fields(&root, Subject::root(Some(ROOT_RECORD)))
            .map_err(|e| e.in_record(ROOT_RECORD).named(Name::ROOT.as_str()))?;
        root.fill_in(features);
        self.windows = ValidityStack::from_root(root.validity_window());
        tee_record(tee, &self.splitter.record).map_err(|e| e.in_record(ROOT_RECORD))?;
        self.stage = Stage::Files(sequence_check);
        self.next_record_number = ROOT_RECORD + 1;
        Ok(Step::Root(Box::new(root)))
    }

    /// Reads on to the next file or signature object.
    fn object(&mut self, tee: &mut impl Write) -> Result<Step, Error> {
        loop {
            let record_number = self.next_record_number;
            let next = self.splitter.next_record(self.in_signed_part, tee);
            let text = match next.map_err(|e| e.in_record(record_number))? {
                NextRecord::Input => return Ok(Step::Input),
                NextRecord::End => {
                    return Err(Error::manifest(
                        ManifestProblem::NoTrailer,
                        "manifest lacks the trailer object, it is truncated".into(),
                    ))
                }
                NextRecord::Text(text) => text,
            };
            let decoded = RecordDecoder::record(text, record_number)?;
            self.next_record_number += 1;
            match decoded {
                // Nothing may come behind the trailer, not even an empty
                // record or whitespace.
                DecodedObject::Trailer if self.splitter.ends_with_trailer() => {
                    self.in_signed_part = false;
                    self.trailer_record_number = Some(record_number);
                    return Ok(Step::End);
                }
                DecodedObject::Trailer => return Err(Error::data_after_trailer(self.next_record_number)),
                DecodedObject::Other if self.in_signed_part => {
                    tee_record(tee, &self.splitter.record).map_err(|e| e.in_record(record_number))?;
                }
                DecodedObject::Other => {}
                DecodedObject::Signature(signature) => {
                    // The signed part ends in front of the first one.
                    self.stage = Stage::Signatures;
                    self.in_signed_part = false;
                    self.last_record_number = record_number;
                    return Ok(Step::Signature(signature));
                }
                DecodedObject::File(object) => {
                    // A file object behind a signature is one the signature
                    // does not cover.
                    let Stage::Files(sequence_check) = &mut self.stage else {
                        return Err(Error::file_after_signature(record_number));
                    };
                    let (mut object, vacant) = object?;
                    // The window is taken before the object is the last
                    // one, against the name of the one before it.
                    let inherited = self.windows.admit(sequence_check.last(), &object);
                    let checked = sequence_check
                        .check_fields(&object, vacant, Subject::new(&object, record_number))
                        .and_then(|()| sequence_check.admit(&object, record_number));
                    checked.map_err(|e| e.in_record(record_number).named(object.name().as_str()))?;
                    object.fill_in(sequence_check.features());
                    object.set_inherited_window(inherited);
                    tee_record(tee, &self.splitter.record).map_err(|e| e.in_record(record_number))?;
                    self.last_record_number = record_number;
                    return Ok(Step::File(object));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::{ErrorKind, Field};
    use crate::object::{DosFlags, FlagStates, InodeFlags};
    use crate::reader::READ_SIZE;
    use crate::testing::{manifest, sequence, ROOT, SIGNATURE, TRAILER};
    use crate::testing::{read_whole, unordered_root, Whole, HELLO, PIECES};
    use crate::{Complete, Features, GptPartition, InodeType, Object, Order, Reader, RootObject, Sha256};
    use std::collections::BTreeMap;

    /// Reads `bytes` to the end and returns the names of the file objects
    /// and the number of signature objects.
    fn read(bytes: &[u8]) -> Result<(Vec<String>, usize), Error> {
        let mut names = Vec::new();
        let mut signatures = 0;
        for object in Reader::open(bytes) {
            match object? {
                Object::Root(_) => {}
                Object::File(object) => names.push(object.unverified().name().to_string()),
                Object::Signature(_) => signatures += 1,
            }
        }
        Ok((names, signatures))
    }

    /// The problem with `bytes` and the record it is in.
    fn problem(bytes: &[u8]) -> (ManifestProblem, Option<u64>) {
        let e = read(bytes).expect_err("the manifest was taken");
        match e.kind() {
            ErrorKind::Manifest(problem) => (problem, e.record_number()),
            other => panic!("{:?}: {}", other, e),
        }
    }

    #[test]
    fn reads_a_manifest() {
        let file = format!(
            r#"{{"mTimeNSec":1700000000000000000,"mode":420,"name":"EFI/BOOT/BOOTX64.EFI","sha256":"{}","size":5}}"#,
            HELLO
        );
        let m = read_whole(&sequence(&[
            concat!(
                r#"{"features":["device","gid","hardlink","mode","mtime","sha256","size","symlink","uid"],"#,
                r#""mTimeNSec":7,"mediaType":"application/vnd.uapi.16.manifest","mode":509}"#
            ),
            r#"{"mode":493,"name":"EFI","type":"dir","uid":0,"gid":0}"#,
            r#"{"name":"EFI/BOOT","type":"dir"}"#,
            &file,
            r#"{"name":"empty","size":0}"#,
            r#"{"contents":[{"literal":"aGVsbG8="}],"name":"literal.txt","mode":420}"#,
            r#"{"contents":[{"literal":"aGVsbG8="}],"name":"link","type":"lnk"}"#,
            SIGNATURE,
            r#"{"mediaType":"application/x-unknown","whatever":1}"#,
            TRAILER,
        ]))
        .unwrap();
        assert_eq!(
            (m.root.inode.mtime_nsec(), m.root.inode.mode().map(crate::Mode::bits)),
            (Some(7), Some(0o775))
        );
        let names: Vec<&str> = m.objects.iter().map(|object| object.name().as_str()).collect();
        assert_eq!(
            names,
            [
                "EFI",
                "EFI/BOOT",
                "EFI/BOOT/BOOTX64.EFI",
                "empty",
                "literal.txt",
                "link"
            ]
        );
        assert_eq!(m.objects[2].sha256(), Some(Sha256::digest(b"hello")));
        assert_eq!(m.objects[3].sha256(), Some(Sha256::EMPTY));
        assert_eq!(m.objects[4].size(), Some(5));
        assert_eq!(m.objects[5].inode_type(), InodeType::Symlink);
        assert_eq!(m.signatures.len(), 1);
        assert_eq!(m.signatures[0].mechanism, "pkcs7");
        assert_eq!(m.signatures[0].data.as_deref(), Some(&[0u8, 0, 0][..]));
        // The least a manifest is.
        let least = read_whole(&sequence(&[ROOT, TRAILER])).unwrap();
        assert_eq!((least.root, least.objects.len()), (unordered_root(), 0));
    }

    #[test]
    fn tree_order() {
        let dir = |name: &str| format!(r#"{{"name":"{}","type":"dir"}}"#, name);
        let file = |name: &str| format!(r#"{{"name":"{}","size":0}}"#, name);
        let read_names = |records: &[String]| {
            let records: Vec<&str> = records.iter().map(String::as_str).collect();
            read(&manifest(&records))
        };
        let good = [dir("a"), dir("a/b"), file("a/b/c"), file("a/d"), file("e")];
        assert_eq!(read_names(&good).unwrap().0.len(), 5);
        for (records, record) in [
            (vec![file("a/x")], 1),
            (vec![dir("a"), file("b"), file("a/x")], 3),
            (vec![file("a"), file("a/x")], 2),
        ] {
            let records: Vec<&str> = records.iter().map(String::as_str).collect();
            assert_eq!(
                problem(&manifest(&records)),
                (ManifestProblem::Misplaced, Some(record)),
                "{:?}",
                records
            );
        }
    }

    /// The root file object of a manifest that declares `complete` where it
    /// is a value, and the code point order where `order` says so, with its
    /// keys in their order, as a writer writes them.
    fn declaring(complete: Option<&str>, order: bool) -> String {
        let complete = complete.map_or_else(String::new, |value| format!(r#""complete":"{}","#, value));
        let order = if order { r#","order":"codepoint""# } else { "" };
        format!(
            r#"{{{}"mediaType":"application/vnd.uapi.16.manifest"{}}}"#,
            complete, order
        )
    }

    /// A manifest that is not complete may leave out directories. The
    /// reader takes the objects below them, with an order and without, and
    /// a writer writes them back as they were. In a complete one, which
    /// says so or says nothing, the first object of a directory it leaves
    /// out is misplaced, and in one that lists no directories a directory
    /// is refused.
    #[test]
    fn incomplete_manifests() {
        let files = [
            r#"{"name":"a/b/x"}"#,
            r#"{"name":"a/b/y"}"#,
            r#"{"name":"a/c"}"#,
            r#"{"name":"d"}"#,
        ];
        let with_directories = [
            r#"{"name":"a","type":"dir"}"#,
            r#"{"name":"a/b/x"}"#,
            r#"{"name":"a/c"}"#,
            r#"{"name":"d/e","type":"dir"}"#,
            r#"{"name":"d/e/f"}"#,
        ];
        let with = |root: &str, records: &[&str]| {
            let records = [&[root][..], records, &[TRAILER]].concat();
            sequence(&records)
        };
        let names_of_files = ["a/b/x", "a/b/y", "a/c", "d"];
        let names_with_directories = ["a", "a/b/x", "a/c", "d/e", "d/e/f"];
        for order in [false, true] {
            for (complete, records, names, read_as) in [
                ("no-dir", &files[..], &names_of_files[..], Complete::NoDir),
                ("no", &files, &names_of_files, Complete::No),
                ("no", &with_directories, &names_with_directories, Complete::No),
                ("later", &files, &names_of_files, Complete::No),
            ] {
                let bytes = with(&declaring(Some(complete), order), records);
                let m = read_whole(&bytes).unwrap();
                assert_eq!(m.root.complete(), read_as);
                let read: Vec<&str> = m.objects.iter().map(|object| object.name().as_str()).collect();
                assert_eq!(read, names);
                // A writer writes it back, with what the reader took
                // `complete` for.
                let written = crate::testing::write_whole(&m).unwrap();
                assert_eq!(written, with(&declaring(Some(read_as.as_str()), order), records));
            }
            for complete in [None, Some("yes")] {
                let bytes = with(&declaring(complete, order), &files);
                assert_eq!(problem(&bytes), (ManifestProblem::Misplaced, Some(1)));
                let bytes = with(&declaring(complete, order), &with_directories);
                assert_eq!(problem(&bytes), (ManifestProblem::Misplaced, Some(2)));
            }
            let bytes = with(&declaring(Some("no-dir"), order), &with_directories);
            assert_eq!(problem(&bytes), (ManifestProblem::DirectoryNotPermitted, Some(1)));
        }
    }

    /// In a manifest that is not complete, an object below a directory that
    /// the manifest leaves out inherits the windows of the directories it is
    /// in that the manifest lists, and the root's. The reader keeps the
    /// windows of the directories that are listed, and leaves them where an
    /// object is no longer in them, as it does in a complete manifest: a
    /// directory that is left out has no window of its own.
    #[test]
    fn windows_of_directories_left_out() {
        for order in ["", r#","order":"codepoint""#] {
            let root = format!(
                r#"{{"complete":"no","mediaType":"application/vnd.uapi.16.manifest"{},"validUntilUSec":1000}}"#,
                order
            );
            let bytes = sequence(&[
                &root,
                r#"{"name":"d","type":"dir","validUntilUSec":200}"#,
                r#"{"name":"d/m/x"}"#,
                r#"{"name":"d/m/y"}"#,
                r#"{"name":"d/n/o/p"}"#,
                r#"{"name":"d/z"}"#,
                r#"{"name":"e/f/g"}"#,
                r#"{"name":"r","type":"dir","validity":"revoked"}"#,
                r#"{"name":"r/s/t"}"#,
                r#"{"name":"u/v"}"#,
                TRAILER,
            ]);
            let m = read_whole(&bytes).unwrap();
            let problem = |name: &str, now| {
                let object = m.objects.iter().find(|o| o.name().as_str() == name).unwrap();
                object.check_validity(now).err().map(|e| (e.kind(), e.to_string()))
            };
            let expired = |name: &str, what: &str| {
                let message = format!("'{}' is in {}, which has expired", name, what);
                Some((ErrorKind::Expired, message))
            };
            // In d, also below the directories that are left out.
            for name in ["d/m/x", "d/m/y", "d/n/o/p", "d/z"] {
                assert_eq!(problem(name, 100), None, "{}", name);
                assert_eq!(problem(name, 200), expired(name, "'d'"), "{}", name);
            }
            // e/f/g comes after d, and is in the root alone.
            assert_eq!(problem("e/f/g", 500), None);
            assert_eq!(problem("e/f/g", 1000), expired("e/f/g", "the manifest"));
            // In r, which is revoked, below a directory that is left out.
            assert_eq!(
                problem("r/s/t", 0),
                Some((ErrorKind::Revoked, "'r/s/t' is in 'r', which is revoked".to_string()))
            );
            // u/v comes after r.
            assert_eq!(problem("u/v", 500), None);
        }
    }

    /// In a manifest that is not complete and declares no order, an object
    /// below a directory that the manifest lists, but not among the objects
    /// that follow it right away, inherits neither the window nor the
    /// revocation of that directory: `a/y` after `b`, and `c/x` before `c`.
    /// With the code point order the reader refuses `a/y`.
    #[test]
    fn windows_of_directories_listed_apart() {
        let records = [
            r#"{"name":"a","type":"dir","validity":"revoked"}"#,
            r#"{"name":"a/x"}"#,
            r#"{"name":"b"}"#,
            r#"{"name":"a/y"}"#,
            r#"{"name":"c/x"}"#,
            r#"{"name":"d"}"#,
            r#"{"name":"c","type":"dir","validity":"revoked"}"#,
            TRAILER,
        ];
        let bytes = sequence(&[&[declaring(Some("no"), false).as_str()][..], &records].concat());
        let m = read_whole(&bytes).unwrap();
        let revoked = |name: &str| {
            let object = m.objects.iter().find(|o| o.name().as_str() == name).unwrap();
            object.check_validity(0).map_err(|e| e.kind()) == Err(ErrorKind::Revoked)
        };
        for name in ["a", "a/x", "c"] {
            assert!(revoked(name), "{}", name);
        }
        for name in ["b", "a/y", "c/x", "d"] {
            assert!(!revoked(name), "{}", name);
        }
        let bytes = sequence(&[&[declaring(Some("no"), true).as_str()][..], &records].concat());
        assert_eq!(problem(&bytes), (ManifestProblem::OutOfOrder, Some(4)));
    }

    #[test]
    fn repeated_names() {
        // A name right after itself, or right after the entries of the
        // directory it names, is found in any order.
        for records in [
            &[r#"{"name":"a"}"#, r#"{"name":"a"}"#][..],
            &[
                r#"{"name":"d","type":"dir"}"#,
                r#"{"name":"d/x"}"#,
                r#"{"name":"d","type":"dir"}"#,
            ],
        ] {
            assert_eq!(
                problem(&manifest(records)).0,
                ManifestProblem::DuplicateName,
                "{:?}",
                records
            );
        }
        // A name that comes again later is only found if the manifest
        // declares an order.
        let later = manifest(&[r#"{"name":"a"}"#, r#"{"name":"b"}"#, r#"{"name":"a"}"#]);
        assert_eq!(read(&later).unwrap().0, ["a", "b", "a"]);
        let declared = sequence(&[
            r#"{"mediaType":"application/vnd.uapi.16.manifest","order":"codepoint"}"#,
            r#"{"name":"a"}"#,
            r#"{"name":"b"}"#,
            r#"{"name":"a"}"#,
            TRAILER,
        ]);
        assert_eq!(problem(&declared), (ManifestProblem::OutOfOrder, Some(3)));
        // Names that differ by case, by a byte or by a prefix are not the
        // same.
        let m = read_whole(&manifest(&[r#"{"name":"A"}"#, r#"{"name":"a"}"#, r#"{"name":"a."}"#])).unwrap();
        assert_eq!(m.objects.len(), 3);
    }

    #[test]
    fn the_declared_order() {
        // A consumer that relies on the order checks that the manifest
        // declares it. File objects that are in it are not enough, and a
        // root that declares none has none, unlike a new one.
        let sorted = manifest(&[r#"{"name":"a"}"#, r#"{"name":"b"}"#]);
        let root = read_whole(&sorted).unwrap().root;
        assert_eq!(root.order(), None);
        assert_eq!(RootObject::default().order(), Some(Order::Codepoint));
        // An order the specification does not have, or null, declares none.
        for order in [r#""later""#, r#""Codepoint""#, "null"] {
            let root = format!(
                r#"{{"mediaType":"application/vnd.uapi.16.manifest","order":{}}}"#,
                order
            );
            let bytes = sequence(&[&root, TRAILER]);
            assert_eq!(read_whole(&bytes).unwrap().root.order(), None, "{}", order);
        }
        let declared = sequence(&[
            r#"{"mediaType":"application/vnd.uapi.16.manifest","order":"codepoint"}"#,
            r#"{"name":"a"}"#,
            TRAILER,
        ]);
        let root = read_whole(&declared).unwrap().root;
        assert_eq!(root.order(), Some(Order::Codepoint));
    }

    #[test]
    fn features() {
        let with = |root: &str, records: &[&str]| sequence(&[&[root][..], records, &[TRAILER]].concat());
        // A field of a feature the manifest does not record, on any file
        // object, the root's too.
        assert_eq!(
            problem(&manifest(&[r#"{"name":"a","mTimeNSec":5}"#])),
            (ManifestProblem::UnlistedFeature, Some(1))
        );
        let root = r#"{"mediaType":"application/vnd.uapi.16.manifest","features":["size"]}"#;
        assert_eq!(
            problem(&with(root, &[r#"{"name":"a","mode":420}"#])),
            (ManifestProblem::UnlistedFeature, Some(1))
        );
        let e = read_whole(&with(
            r#"{"mediaType":"application/vnd.uapi.16.manifest","uid":0,"features":[]}"#,
            &[],
        ))
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Manifest(ManifestProblem::UnlistedFeature));
        // The error names the field and the record.
        assert_eq!((e.record_number(), e.field()), (Some(0), Some(Field::Uid)));
        let e = read(&manifest(&[r#"{"name":"a","mTimeNSec":5}"#])).unwrap_err();
        assert_eq!(
            (e.record_number(), e.name(), e.field()),
            (Some(1), Some("a"), Some(Field::MtimeNsec))
        );
        // The fields of the file system and of partitions belong to
        // features too.
        for (root, records, field) in [
            (
                r#"{"mediaType":"application/vnd.uapi.16.manifest","readOnly":true}"#,
                &[][..],
                Field::ReadOnly,
            ),
            (
                r#"{"mediaType":"application/vnd.uapi.16.manifest","fsLabel":"ESP"}"#,
                &[],
                Field::FsLabel,
            ),
            (
                r#"{"mediaType":"application/vnd.uapi.16.manifest","fsUUID":"11111111-2222-3333-4444-555555555555"}"#,
                &[],
                Field::FsUuid,
            ),
            (
                r#"{"mediaType":"application/vnd.uapi.16.manifest","fatSerial":"1234-ABCD"}"#,
                &[],
                Field::FatSerial,
            ),
            (
                r#"{"mediaType":"application/vnd.uapi.16.manifest","gptDiskUuid":"11111111-2222-3333-4444-555555555555"}"#,
                &[],
                Field::GptDiskUuid,
            ),
            (ROOT, &[r#"{"name":"a","readOnly":false}"#], Field::ReadOnly),
            (ROOT, &[r#"{"name":"a","gptLabel":"l"}"#], Field::GptLabel),
            (ROOT, &[r#"{"name":"a","gptFlags":0}"#], Field::GptFlags),
            (ROOT, &[r#"{"name":"a","gptFlagNoAuto":false}"#], Field::GptFlagNoAuto),
        ] {
            let e = read(&with(root, records)).unwrap_err();
            assert_eq!(
                (e.kind(), e.field()),
                (ErrorKind::Manifest(ManifestProblem::UnlistedFeature), Some(field)),
                "{} {:?}",
                root,
                records
            );
        }
        // A size of 0 that the hash of no data follows from names the size,
        // not the hash it gives.
        let sized = with(
            r#"{"mediaType":"application/vnd.uapi.16.manifest","features":["sha256"]}"#,
            &[r#"{"name":"a","size":0}"#],
        );
        assert_eq!(read(&sized).unwrap_err().field(), Some(Field::Size));
        // A symbolic link without its target in a manifest that records
        // them.
        assert_eq!(
            problem(&manifest(&[r#"{"name":"l","type":"lnk"}"#])),
            (ManifestProblem::NoTarget, Some(1))
        );
        let quiet = r#"{"mediaType":"application/vnd.uapi.16.manifest","features":["size"]}"#;
        assert!(read(&with(quiet, &[r#"{"name":"l","type":"lnk"}"#])).is_ok());
        // What the features say about the fields an object does not have.
        let root = concat!(
            r#"{"mediaType":"application/vnd.uapi.16.manifest","#,
            r#""features":["flag-hidden","flag-no-cow","gpt-flags","gpt-label","read-only","user-xattr"]}"#
        );
        let read_only = format!(
            r#"{{"name":"b","readOnly":true,"gptFlags":{}}}"#,
            GptPartition::FLAG_READ_ONLY
        );
        let bytes = with(
            root,
            &[
                r#"{"name":"a","flagHidden":true,"gptLabel":"l"}"#,
                &read_only,
                r#"{"name":"c"}"#,
                r#"{"name":"d","readOnly":true}"#,
                r#"{"name":"l","type":"lnk"}"#,
            ],
        );
        let root = read_whole(&bytes).unwrap().root;
        assert_eq!(
            root.features(),
            Features::FLAG_HIDDEN
                | Features::FLAG_NO_COW
                | Features::GPT_FLAGS
                | Features::GPT_LABEL
                | Features::READ_ONLY
                | Features::USER_XATTR
        );
        // The root has the inode flags. It has no DOS attributes at all.
        assert_eq!(root.inode.flags().get(InodeFlags::NO_COW), Some(false));
        assert_eq!(root.inode.read_only(), Some(false));
        assert_eq!(root.inode.user_xattr_map().map(BTreeMap::len), Some(0));
        let m = read_whole(&bytes).unwrap();
        let a = &m.objects[0];
        assert_eq!(a.dos_flags().get(DosFlags::HIDDEN), Some(true));
        assert_eq!(a.dos_flags().get(DosFlags::SYSTEM), None);
        assert_eq!(a.inode().flags().get(InodeFlags::NO_COW), Some(false));
        assert_eq!(a.inode().read_only(), Some(false));
        assert_eq!(a.inode().user_xattr_map().map(BTreeMap::len), Some(0));
        assert_eq!(m.objects[1].inode().read_only(), Some(true));
        // A missing gptFlags has only those flags set whose fields are true
        // where the manifest records it, which a reader fills in, for a
        // regular file without any gpt field as well: 0 where none is, and
        // the read-only flag for a read-only file.
        assert_eq!(a.gpt().map(|gpt| gpt.flags), Some(Some(0)));
        assert!(a.filled_in().contains(Field::GptFlags));
        assert_eq!(m.objects[2].gpt().map(|gpt| gpt.flags), Some(Some(0)));
        let d = &m.objects[3];
        assert_eq!(d.gpt().map(|gpt| gpt.flags), Some(Some(GptPartition::FLAG_READ_ONLY)));
        assert!(d.filled_in().contains(Field::GptFlags));
        // A symbolic link has no flags.
        let link = &m.objects[4];
        assert_eq!(
            (link.dos_flags(), link.inode().flags()),
            (FlagStates::default(), FlagStates::default())
        );
        // The same in a manifest that records no more than gpt-flags and
        // read-only, and in one with the features of the other two fields,
        // for each of the three alone, all three, and none.
        let two = r#"{"mediaType":"application/vnd.uapi.16.manifest","features":["gpt-flags","read-only"]}"#;
        let four = concat!(
            r#"{"mediaType":"application/vnd.uapi.16.manifest","#,
            r#""features":["gpt-flag-grow-file-system","gpt-flag-no-auto","gpt-flags","read-only"]}"#
        );
        let (no_auto, grow) = (GptPartition::FLAG_NO_AUTO, GptPartition::FLAG_GROW_FILE_SYSTEM);
        let read_only = GptPartition::FLAG_READ_ONLY;
        for (root, record, flags) in [
            (two, r#"{"name":"x","readOnly":true}"#, read_only),
            (four, r#"{"name":"x"}"#, 0),
            (four, r#"{"name":"x","gptFlagNoAuto":false,"readOnly":false}"#, 0),
            (four, r#"{"name":"x","readOnly":true}"#, read_only),
            (four, r#"{"name":"x","gptFlagNoAuto":true}"#, no_auto),
            (four, r#"{"name":"x","gptFlagGrowFileSystem":true}"#, grow),
            (
                four,
                r#"{"name":"x","gptFlagGrowFileSystem":true,"gptFlagNoAuto":true,"readOnly":true}"#,
                no_auto | grow | read_only,
            ),
        ] {
            let x = read_whole(&with(root, &[record])).unwrap().objects.remove(0);
            assert_eq!(x.gpt().and_then(GptPartition::flags), Some(flags), "{}", record);
            assert!(x.filled_in().contains(Field::GptFlags), "{}", record);
            assert!(!x.stated_features().contains(Features::GPT_FLAGS), "{}", record);
        }
        // Without the features nothing is known about them.
        let m = read_whole(&manifest(&[r#"{"name":"a"}"#])).unwrap();
        let a = &m.objects[0];
        assert_eq!(
            (a.dos_flags(), a.inode().flags()),
            (FlagStates::default(), FlagStates::default())
        );
        assert_eq!((a.inode().user_xattr_map(), a.inode().read_only()), (None, None));
        assert_eq!(m.root, unordered_root());
    }

    #[test]
    fn records() {
        let files = [r#"{"name":"a","size":0}"#, r#"{"name":"b","type":"dir"}"#];
        let plain = manifest(&files);
        assert_eq!(read(&plain).unwrap(), (vec!["a".to_string(), "b".to_string()], 0));
        // A newline at the end of a record is not needed.
        let mut unended = sequence(&[&[ROOT][..], &files].concat());
        unended.push(RECORD_SEPARATOR);
        unended.extend(TRAILER.as_bytes());
        assert_eq!(read(&unended).unwrap(), read(&plain).unwrap());
        // A record of nothing but whitespace, or of nothing at all, holds no
        // object, and is refused wherever it is, as the record that the next
        // object would have been.
        let records = [ROOT, files[0], files[1], TRAILER];
        for empty in [&b"\x1e"[..], b"\x1e ", b"\x1e\n\t", b"\x1e\r\n"] {
            for at in 0..records.len() {
                let bytes = [&sequence(&records[..at])[..], empty, &sequence(&records[at..])].concat();
                assert_eq!(
                    problem(&bytes),
                    (ManifestProblem::EmptyRecord, Some(at as u64)),
                    "{:?} {}",
                    empty,
                    at
                );
            }
        }
        // Behind the trailer object there is the newline that ends its
        // record, and nothing else: no empty record and no whitespace.
        for behind in [&b" "[..], b"\r", b" \r\n", b"\t\n"] {
            let mut bytes = sequence(&[ROOT, TRAILER]);
            bytes.pop();
            bytes.extend(behind);
            assert!(read(&bytes).is_ok(), "{:?}", behind);
        }
        for behind in [
            &[RECORD_SEPARATOR][..],
            &[RECORD_SEPARATOR, b'\n'],
            &[RECORD_SEPARATOR, RECORD_SEPARATOR],
            b"\n",
            b" ",
            b"\r\n",
            b"\t",
        ] {
            let mut bytes = sequence(&[ROOT, TRAILER]);
            bytes.extend(behind);
            assert_eq!(
                problem(&bytes),
                (ManifestProblem::DataAfterTrailer, Some(2)),
                "{:?}",
                behind
            );
        }
        let crlf: Vec<u8> = String::from_utf8(plain.clone())
            .unwrap()
            .replace('\n', "\r\n")
            .into_bytes();
        assert_eq!(read(&crlf).unwrap(), read(&plain).unwrap());
        // Whitespace is JSON's, as systemd has it: whitespace beyond ASCII
        // is not nothing, and neither is a form feed or a vertical tab, on
        // its own or next to whitespace.
        for odd in ["\u{2028}", "\u{a0}", "\u{b}", "\u{c}", " \u{c}\n"] {
            let mut bytes = sequence(&[ROOT]);
            bytes.push(RECORD_SEPARATOR);
            bytes.extend(odd.as_bytes());
            bytes.extend(sequence(&[TRAILER]));
            assert_eq!(problem(&bytes), (ManifestProblem::NotJson, Some(1)), "{:?}", odd);
        }
    }

    #[test]
    fn what_is_no_sequence_of_records() {
        assert_eq!(problem(b""), (ManifestProblem::NoObjects, None));
        // A record separator with nothing but whitespace behind it up to the
        // end holds no object either, and no record separator follows that
        // would make it an empty record.
        for nothing in [&b"\x1e"[..], b"\x1e\n", b"\x1e \r\n"] {
            assert_eq!(problem(nothing), (ManifestProblem::NoObjects, None), "{:?}", nothing);
        }
        assert_eq!(
            problem(&[RECORD_SEPARATOR, b'\n', RECORD_SEPARATOR]),
            (ManifestProblem::EmptyRecord, Some(0))
        );
        // Every record starts with a record separator.
        assert_eq!(problem(ROOT.as_bytes()), (ManifestProblem::NoRecordSeparator, Some(0)));
        assert_eq!(problem(b"garbage"), (ManifestProblem::NoRecordSeparator, Some(0)));
        let mut bom = b"\xef\xbb\xbf".to_vec();
        bom.extend(manifest(&[]));
        let e = read(&bom).unwrap_err();
        assert_eq!(
            e.to_string(),
            "manifest record 0: the record does not start with a record separator but with byte 0xef"
        );
        // What comes after a record belongs to it up to the next separator.
        let mut junk = sequence(&[ROOT]);
        junk.extend(b"junk");
        junk.extend(sequence(&[TRAILER]));
        assert_eq!(problem(&junk), (ManifestProblem::NotJson, Some(0)));
        let mut junk = manifest(&[]);
        junk.extend(b"junk");
        assert_eq!(problem(&junk), (ManifestProblem::NotJson, Some(1)));
        // A NUL byte and bytes that are not UTF-8. Behind the trailer they
        // are data behind the trailer like any other.
        for (bad, expected) in [
            (&b"\0"[..], ManifestProblem::NulByte),
            (&b"\xff"[..], ManifestProblem::NotUtf8),
        ] {
            let mut bytes = sequence(&[ROOT]);
            bytes.push(RECORD_SEPARATOR);
            bytes.extend(br#"{"name":"a"#);
            bytes.extend(bad);
            bytes.extend(br#""}"#);
            bytes.extend(sequence(&[TRAILER]));
            assert_eq!(problem(&bytes), (expected, Some(1)));
            let mut bytes = manifest(&[]);
            bytes.push(RECORD_SEPARATOR);
            bytes.extend(bad);
            assert_eq!(problem(&bytes), (ManifestProblem::DataAfterTrailer, Some(2)));
        }
        let mut bytes = sequence(&[ROOT]);
        bytes.extend([RECORD_SEPARATOR, b' ', 0, b' ']);
        bytes.extend(sequence(&[TRAILER]));
        assert_eq!(problem(&bytes), (ManifestProblem::NulByte, Some(1)));
    }

    #[test]
    fn the_largest_record() {
        // A record is its bytes from its separator up to the next one, the
        // newline at its end included.
        let record = |len: usize| {
            let frame = "\x1e{\"name\":\"x\",\"size\":0,\"pad\":\"\"}\n";
            let pad = "p".repeat(len - frame.len());
            format!(r#"{{"name":"x","size":0,"pad":"{}"}}"#, pad)
        };
        let refused = |bytes: &[u8]| {
            let e = read(bytes).unwrap_err();
            (e.kind(), e.record_number())
        };
        let fits = record(MAX_RECORD_SIZE);
        assert_eq!(sequence(&[&fits]).len(), MAX_RECORD_SIZE);
        assert_eq!(read(&manifest(&[&fits])).unwrap().0, ["x"]);
        let too_large = record(MAX_RECORD_SIZE + 1);
        let bytes = manifest(&[&too_large]);
        assert_eq!(refused(&bytes), (ErrorKind::TooLarge, Some(1)));
        assert_eq!(
            read(&bytes).unwrap_err().to_string(),
            format!("manifest record 1: the record exceeds {} bytes", MAX_RECORD_SIZE)
        );
        // A record that is too large is that before it is anything else,
        // and before its end was seen.
        let mut bytes = sequence(&[ROOT]);
        bytes.push(RECORD_SEPARATOR);
        bytes.resize(bytes.len() + MAX_RECORD_SIZE, 0);
        bytes.extend(sequence(&[TRAILER]));
        assert_eq!(refused(&bytes), (ErrorKind::TooLarge, Some(1)));
        let mut bytes = sequence(&[ROOT]);
        bytes.push(RECORD_SEPARATOR);
        bytes.resize(bytes.len() + MAX_RECORD_SIZE + 2 * READ_SIZE, b'x');
        assert_eq!(refused(&bytes), (ErrorKind::TooLarge, Some(1)));
    }

    #[test]
    fn the_order_of_the_objects() {
        let file = r#"{"name":"x"}"#;
        let other = r#"{"mediaType":"application/x-other","name":5,"contents":7}"#;
        assert_eq!(problem(&sequence(&[ROOT])), (ManifestProblem::NoTrailer, None));
        assert_eq!(problem(&sequence(&[ROOT, file])), (ManifestProblem::NoTrailer, None));
        for behind in [file, "{", TRAILER, other, "5"] {
            assert_eq!(
                problem(&sequence(&[ROOT, TRAILER, behind])),
                (ManifestProblem::DataAfterTrailer, Some(2)),
                "{}",
                behind
            );
        }
        // Signature objects come after the file objects. An object of an
        // unknown media type can be anywhere and is passed over.
        let read_all = |records: &[&str]| read(&sequence(records));
        assert_eq!(read_all(&[ROOT, SIGNATURE, TRAILER]).unwrap(), (vec![], 1));
        assert_eq!(
            read_all(&[ROOT, other, file, other, SIGNATURE, other, SIGNATURE, other, TRAILER]).unwrap(),
            (vec!["x".to_string()], 2)
        );
        assert_eq!(
            problem(&sequence(&[ROOT, SIGNATURE, file, TRAILER])),
            (ManifestProblem::FileAfterSignature, Some(2))
        );
        // That it is a file object after a signature comes before what is
        // wrong with it. That it is no object comes before both.
        assert_eq!(
            problem(&sequence(&[ROOT, SIGNATURE, r#"{"name":"/x","size":"y"}"#, TRAILER])),
            (ManifestProblem::FileAfterSignature, Some(2))
        );
        assert_eq!(
            problem(&sequence(&[ROOT, SIGNATURE, r#"{"name":"x","mediaType":5}"#, TRAILER])),
            (ManifestProblem::InvalidMediaType, Some(2))
        );
        // The first object is the root file object, and says so with its
        // media type.
        for first in [file, TRAILER, SIGNATURE, other, r#"{"type":"dir"}"#] {
            let e = read(&sequence(&[first, TRAILER])).unwrap_err();
            assert_eq!(
                e.kind(),
                ErrorKind::Manifest(ManifestProblem::InvalidMediaType),
                "{}",
                first
            );
            assert_eq!(e.record_number(), Some(0));
            assert_eq!(
                e.to_string(),
                "manifest record 0: the first object of the manifest is not of the manifest media type"
            );
        }
    }

    /// What [`decode`] returns: the manifest, the number of the record of
    /// every object after the root file object, and what the tee got of
    /// the signed part.
    type Decoded = (Whole, Vec<u64>, Vec<u8>);

    /// A tee that keeps every piece it is given, and holds each to what a
    /// piece is: not empty, and no larger than a record.
    #[derive(Debug, Default)]
    struct Pieces(Vec<Vec<u8>>);

    impl Write for Pieces {
        fn write(&mut self, piece: &[u8]) -> io::Result<usize> {
            assert!(!piece.is_empty() && piece.len() <= MAX_RECORD_SIZE, "{}", piece.len());
            self.0.push(piece.to_vec());
            Ok(piece.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Reads the manifest `bytes` to its end with a decoder that is fed
    /// `size` bytes at a time.
    fn decode(bytes: &[u8], size: usize) -> Result<Decoded, Error> {
        let mut pieces = bytes.chunks(size);
        let mut piece: &[u8] = &[];
        let mut decoder = Decoder::new();
        let mut tee = Pieces::default();
        let mut whole = None;
        let mut numbers = Vec::new();
        loop {
            match decoder.process(&mut tee)? {
                Step::Input => {
                    if piece.is_empty() {
                        let Some(next) = pieces.next() else {
                            decoder.feed_end();
                            continue;
                        };
                        piece = next;
                    }
                    // A decoder that asks for input takes some of it.
                    let taken = decoder.feed(piece);
                    assert_ne!(taken, 0, "{} at a time", size);
                    piece = &piece[taken..];
                }
                Step::Root(root) => {
                    assert!(whole.is_none(), "a second root file object");
                    whole = Some(Whole {
                        root: *root,
                        objects: Vec::new(),
                        signatures: Vec::new(),
                    });
                }
                Step::File(object) => {
                    let whole = whole.as_mut().expect("an object before the root file object");
                    whole.objects.push(*object);
                    numbers.push(decoder.record_number());
                }
                Step::Signature(signature) => {
                    let whole = whole.as_mut().expect("an object before the root file object");
                    whole.signatures.push(signature);
                    numbers.push(decoder.record_number());
                }
                Step::End => {
                    let whole = whole.expect("the end before the root file object");
                    return Ok((whole, numbers, tee.0.concat()));
                }
            }
        }
    }

    /// What the tests compare of an error.
    fn described(error: &Error) -> (ErrorKind, Option<u64>, Option<&str>, Option<Field>, String) {
        (
            error.kind(),
            error.record_number(),
            error.name(),
            error.field(),
            error.to_string(),
        )
    }

    #[test]
    fn decoding_in_pieces() {
        let long = format!(r#"{{"name":"long","size":0,"pad":"{}"}}"#, "p".repeat(3 * READ_SIZE));
        let signed = sequence(&[
            ROOT,
            r#" {"name":"a","size":0}"#,
            &long,
            "\n\n{\"mediaType\":\"application/x-other\"}",
            r#"{"name":"é","type":"dir"}"#,
        ]);
        let mut bytes = signed.clone();
        bytes.extend(sequence(&[SIGNATURE, SIGNATURE, TRAILER]));
        let (whole, numbers, teed) = decode(&bytes, bytes.len()).unwrap();
        assert_eq!(whole, read_whole(&bytes).unwrap());
        assert_eq!((whole.objects.len(), whole.signatures.len()), (3, 2));
        // Objects that are passed over count.
        assert_eq!(numbers, [1, 2, 4, 5, 6]);
        assert_eq!(teed, signed);
        let decoded = (whole, numbers, teed);
        for size in PIECES {
            assert_eq!(decode(&bytes, size).unwrap(), decoded, "{} at a time", size);
        }
        // Behind the trailer object there may be whitespace up to the
        // newline that ends its record.
        for behind in [&b" "[..], b"\r", b" \r\n", b"\t\n"] {
            let mut bytes = sequence(&[ROOT, r#"{"name":"a"}"#, TRAILER]);
            bytes.pop();
            bytes.extend(behind);
            let whole = read_whole(&bytes).unwrap();
            for size in PIECES {
                assert_eq!(
                    decode(&bytes, size).unwrap().0,
                    whole,
                    "{:?} {} at a time",
                    behind,
                    size
                );
            }
        }
    }

    /// The signed part is all that comes before the record of the first
    /// signature object, up to its record separator, or before the record
    /// of the trailer object where there is none: objects that are passed
    /// over, and the whitespace around the text of a record, the root's
    /// too. The tee gets all of it, each byte once, in whatever pieces the
    /// manifest comes, and nothing behind it. So its hash is the same in
    /// every case, and the same as that of the bytes: what a UUID that is
    /// derived from it needs.
    #[test]
    fn the_signed_part_in_pieces() {
        let long = format!(r#"{{"name":"long","size":0,"pad":"{}"}}"#, "p".repeat(3 * READ_SIZE));
        let other = r#"{"mediaType":"application/x-other"}"#;
        let signed = sequence(&[
            &format!("\t{}", ROOT),
            "{\"name\":\"a\",\"size\":0} \r",
            &long,
            &format!("\n\n{}", other),
            "{\"name\":\"\u{e9}\",\"type\":\"dir\"} ",
        ]);
        let hash = Sha256::digest(&signed);
        for behind in [&[SIGNATURE, other, SIGNATURE, TRAILER][..], &[TRAILER]] {
            let bytes = [&signed[..], &sequence(behind)].concat();
            for size in PIECES.into_iter().chain([bytes.len()]) {
                let (.., teed) = decode(&bytes, size).unwrap();
                assert_eq!(Sha256::digest(&teed), hash, "{} at a time", size);
                assert_eq!(teed, signed, "{} at a time", size);
            }
        }
        // A manifest that fails after its signed part had it handed over
        // whole all the same, and nothing behind it.
        let bytes = [&signed[..], &sequence(&[SIGNATURE, r#"{"name":"b"}"#])].concat();
        let mut decoder = Decoder::new();
        let mut tee = Pieces::default();
        let mut taken = 0;
        let e = loop {
            match decoder.process(&mut tee) {
                Ok(Step::Input) if taken == bytes.len() => decoder.feed_end(),
                Ok(Step::Input) => taken += decoder.feed(&bytes[taken..]),
                Ok(Step::End) => panic!("the manifest was taken"),
                Ok(_) => {}
                Err(e) => break e,
            }
        };
        assert_eq!(e.kind(), ErrorKind::Manifest(ManifestProblem::FileAfterSignature));
        assert_eq!(tee.0.concat(), signed);
    }

    /// Fails its write number `fail_at` with an error of the kind `kind`,
    /// and takes the others.
    #[derive(Debug)]
    struct Failing {
        writes: usize,
        fail_at: usize,
        kind: io::ErrorKind,
    }

    impl Write for Failing {
        fn write(&mut self, piece: &[u8]) -> io::Result<usize> {
            self.writes += 1;
            if self.writes == self.fail_at {
                return Err(self.kind.into());
            }
            Ok(piece.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// A tee that fails fails the step that handed it over, with an error
    /// of the kind Callback about the record it was given, and the decoder
    /// takes nothing more: also where the tee would block, which does not
    /// say that nothing was lost, as an input that would block does.
    #[test]
    fn a_tee_that_fails() {
        // Each record is its separator and its bytes, two writes. The root
        // takes the writes 1 and 2, the file object "a" 3 and 4, and "b",
        // which is record 2, 5 and 6. The trailer takes none.
        let bytes = sequence(&[ROOT, r#"{"name":"a"}"#, r#"{"name":"b"}"#, TRAILER]);
        for (fail_at, record) in [(1, 0), (2, 0), (4, 1), (5, 2), (6, 2)] {
            for kind in [
                io::ErrorKind::Other,
                io::ErrorKind::WouldBlock,
                io::ErrorKind::Interrupted,
            ] {
                let mut decoder = Decoder::new();
                let mut tee = Failing {
                    writes: 0,
                    fail_at,
                    kind,
                };
                let mut taken = 0;
                let decoded = loop {
                    match decoder.process(&mut tee) {
                        Ok(Step::Input) if taken == bytes.len() => decoder.feed_end(),
                        Ok(Step::Input) => taken += decoder.feed(&bytes[taken..]),
                        Ok(Step::End) => break Ok(()),
                        Ok(_) => {}
                        Err(e) => break Err(e),
                    }
                };
                // Interrupted is no failure of a write: write_all() makes
                // it again, and by the contract of Write nothing was taken
                // of it before. So the tee gets every piece once.
                if kind == io::ErrorKind::Interrupted {
                    assert!(decoded.is_ok(), "{}", fail_at);
                    assert_eq!(tee.writes, 7, "{}", fail_at);
                    continue;
                }
                let e = decoded.unwrap_err();
                assert_eq!(e.kind(), ErrorKind::Callback, "{} {:?}", fail_at, kind);
                assert_eq!(e.record_number(), Some(record), "{} {:?}", fail_at, kind);
                let cause = e.io_error().unwrap();
                assert_ne!(cause.kind(), io::ErrorKind::WouldBlock);
                let failed = format!("manifest record {}: handing over the signed part failed: ", record);
                assert!(e.to_string().starts_with(&failed), "{}", e);
                assert_eq!(decoder.process(&mut tee).unwrap(), Step::End);
            }
        }
    }

    /// A record as large as a record can be, with the separator of the
    /// next one right behind it, is taken in any pieces, and the decoder
    /// holds no more than the record.
    #[test]
    fn the_largest_record_in_pieces() {
        // The separator in front of the record and the newline at its end
        // count.
        let frame = "\x1e{\"name\":\"x\",\"size\":0,\"pad\":\"\"}\n";
        let pad = "p".repeat(MAX_RECORD_SIZE - frame.len());
        let largest = format!(r#"{{"name":"x","size":0,"pad":"{}"}}"#, pad);
        assert_eq!(sequence(&[&largest]).len(), MAX_RECORD_SIZE);
        let bytes = manifest(&[&largest]);
        let whole = read_whole(&bytes).unwrap();
        for size in PIECES.into_iter().chain([bytes.len()]) {
            assert_eq!(decode(&bytes, size).unwrap().0, whole, "{} at a time", size);
            let mut decoder = Decoder::new();
            let mut taken = 0;
            loop {
                match decoder.process(&mut io::sink()).unwrap() {
                    Step::Input if taken == bytes.len() => decoder.feed_end(),
                    Step::Input => taken += decoder.feed(&bytes[taken..][..size.min(bytes.len() - taken)]),
                    Step::File(_) | Step::Signature(_) => {
                        assert_eq!(decoder.splitter.record.len(), MAX_RECORD_TEXT_SIZE)
                    }
                    Step::Root(_) => {}
                    Step::End => break,
                }
                assert!(
                    decoder.splitter.record.capacity() <= MAX_RECORD_TEXT_SIZE,
                    "{} at a time",
                    size
                );
            }
        }
    }

    #[test]
    fn failing_in_pieces() {
        let too_large = format!(r#"{{"name":"x","pad":"{}"}}"#, "p".repeat(MAX_RECORD_SIZE));
        let root_too_large = format!(
            r#"{{"mediaType":"application/vnd.uapi.16.manifest","pad":"{}"}}"#,
            "p".repeat(MAX_RECORD_SIZE)
        );
        // More than the read of a record takes before the first separator.
        let mut unseparated = vec![b'x'; READ_LIMIT + READ_SIZE];
        unseparated.extend(manifest(&[]));
        let mut bom = b"\xef\xbb\xbf".to_vec();
        bom.extend(manifest(&[]));
        let mut behind = manifest(&[]);
        behind.push(RECORD_SEPARATOR);
        let mut nul = sequence(&[ROOT]);
        nul.extend([RECORD_SEPARATOR, b' ', NUL, b' ']);
        nul.extend(sequence(&[TRAILER]));
        let mut not_utf8 = sequence(&[ROOT]);
        not_utf8.extend([RECORD_SEPARATOR, b'"', 0xff, b'"']);
        not_utf8.extend(sequence(&[TRAILER]));
        let mut junk = sequence(&[ROOT]);
        junk.extend(b"junk");
        junk.extend(sequence(&[TRAILER]));
        let empty = [
            &sequence(&[ROOT, r#"{"name":"a"}"#])[..],
            b"\x1e",
            &sequence(&[TRAILER]),
        ]
        .concat();
        let cases = [
            Vec::new(),
            vec![RECORD_SEPARATOR, b'\n', RECORD_SEPARATOR],
            vec![RECORD_SEPARATOR, b'\n'],
            empty,
            sequence(&[ROOT, " ", TRAILER]),
            ROOT.as_bytes().to_vec(),
            unseparated,
            bom,
            sequence(&[ROOT]),
            sequence(&[ROOT, r#"{"name":"x"}"#]),
            manifest(&[&too_large]),
            sequence(&[&root_too_large, TRAILER]),
            behind,
            nul,
            not_utf8,
            junk,
            manifest(&[r#"{"name":"b"}"#, r#"{"name":"a"}"#, r#"{"name":"a/x"}"#]),
            manifest(&[r#"{"name":"a"}"#, r#"{"name":"b","size":"x"}"#]),
            manifest(&[r#"{"name":"a","mTimeNSec":5}"#]),
            sequence(&[ROOT, SIGNATURE, r#"{"name":"x"}"#, TRAILER]),
        ];
        for bytes in &cases {
            let expected = read_whole(bytes).unwrap_err();
            let e = decode(bytes, bytes.len().max(1)).unwrap_err();
            assert_eq!(described(&e), described(&expected));
            for size in PIECES {
                let e = decode(bytes, size).unwrap_err();
                assert_eq!(described(&e), described(&expected), "{} at a time", size);
            }
        }
    }

    #[test]
    fn a_record_over_the_limit() {
        // The record after the root file object has more bytes than a
        // record can have: behind them come more bytes, a separator, or
        // the end of the input.
        let mut start = sequence(&[ROOT]);
        start.push(RECORD_SEPARATOR);
        let mut endless = start.clone();
        endless.resize(start.len() + MAX_RECORD_SIZE + 2 * READ_SIZE, b'x');
        let mut separated = start.clone();
        separated.resize(start.len() + READ_LIMIT, b'x');
        separated.extend(sequence(&[TRAILER]));
        let mut ended = start.clone();
        ended.resize(start.len() + READ_LIMIT, b'x');
        for bytes in [&endless, &separated, &ended] {
            for size in PIECES.into_iter().chain([bytes.len()]) {
                let mut decoder = Decoder::new();
                let mut taken = 0;
                let e = loop {
                    match decoder.process(&mut io::sink()) {
                        Ok(Step::Input) if taken == bytes.len() => decoder.feed_end(),
                        Ok(Step::Input) => taken += decoder.feed(&bytes[taken..][..size.min(bytes.len() - taken)]),
                        Ok(Step::Root(_)) => {}
                        Ok(step) => panic!("{} at a time: {:?}", size, step),
                        Err(e) => break e,
                    }
                };
                assert_eq!(
                    (e.kind(), e.record_number()),
                    (ErrorKind::TooLarge, Some(1)),
                    "{} at a time",
                    size
                );
                // The decoder took the record up to the limit and nothing
                // behind it, and takes nothing once it refused it. It holds
                // no more than the largest record, and does not print it.
                assert_eq!(taken, start.len() + READ_LIMIT, "{} at a time", size);
                assert_eq!(decoder.feed(&bytes[taken..]), 0);
                assert_eq!(decoder.process(&mut io::sink()).unwrap(), Step::End);
                assert!(
                    decoder.splitter.record.capacity() <= MAX_RECORD_TEXT_SIZE,
                    "{} at a time",
                    size
                );
                let debug = format!("{:?}", decoder);
                assert!(debug.len() < READ_SIZE, "{} at a time: {}", size, debug.len());
            }
        }
    }

    /// A file object is in the windows of the directories it is in and of
    /// the root, which it inherits, and its check holds it against them,
    /// with a declared order and without. A directory that is revoked
    /// revokes what is in it. A copy keeps what it inherited, which its own
    /// setters leave alone, a writer writes none of it, and an object made
    /// by hand inherits nothing.
    #[test]
    fn inherited_windows() {
        for order in ["", r#","order":"codepoint""#] {
            let root = format!(
                r#"{{"mediaType":"application/vnd.uapi.16.manifest"{},"validSinceUSec":1000,"validUntilUSec":2000}}"#,
                order
            );
            let bytes = sequence(&[
                &root,
                r#"{"name":"d","type":"dir","validSinceUSec":1100,"validUntilUSec":1900}"#,
                r#"{"name":"d/e","type":"dir","validSinceUSec":1200}"#,
                r#"{"name":"d/e/f","validUntilUSec":1800}"#,
                r#"{"name":"d/g"}"#,
                r#"{"name":"r","type":"dir","validity":"revoked"}"#,
                r#"{"name":"r/f"}"#,
                r#"{"name":"x"}"#,
                TRAILER,
            ]);
            let m = read_whole(&bytes).unwrap();
            let problem = |name: &str, now| {
                let object = m.objects.iter().find(|o| o.name().as_str() == name).unwrap();
                object.check_validity(now).err().map(|e| e.kind())
            };
            // d/e/f ends itself, and starts with d/e.
            assert_eq!(problem("d/e/f", 1199), Some(ErrorKind::NotYetValid));
            assert_eq!(problem("d/e/f", 1200), None);
            assert_eq!(problem("d/e/f", 1800), Some(ErrorKind::Expired));
            // d/g is in the window of d.
            assert_eq!(problem("d/g", 1099), Some(ErrorKind::NotYetValid));
            assert_eq!(problem("d/g", 1899), None);
            assert_eq!(problem("d/g", 1900), Some(ErrorKind::Expired));
            // r is revoked, and so is r/f in it, at any time.
            assert_eq!(problem("r", 1500), Some(ErrorKind::Revoked));
            assert_eq!(problem("r/f", 1500), Some(ErrorKind::Revoked));
            assert_eq!(problem("r/f", 999), Some(ErrorKind::Revoked));
            assert_eq!(problem("x", 2000), Some(ErrorKind::Expired));
            let e = m.objects[3].check_validity(0).unwrap_err();
            assert_eq!(e.name(), Some("d/g"));
            assert_eq!(crate::testing::write_whole(&m).unwrap(), bytes);
            let mut copy = m.objects[2].clone();
            copy.set_validity_window(ValidityWindow::default());
            assert!(copy.check_validity(1850).is_ok());
            assert_eq!(problem("d/e/f", 1850), Some(ErrorKind::Expired));
            let e = copy.check_validity(1199).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::NotYetValid);
            let made = FileObject::new(crate::NameBuf::new("d/e/f").unwrap());
            assert!(made.check_validity(0).is_ok() && made.check_validity(u64::MAX).is_ok());
            // The error names the directory that is revoked or whose window
            // the time is not in, or the manifest for the root, and quotes
            // names as the error of the object's own window does.
            let message_for = |name: &str, now| {
                let object = m.objects.iter().find(|o| o.name().as_str() == name).unwrap();
                object.check_validity(now).unwrap_err().to_string()
            };
            assert_eq!(
                message_for("d/e/f", 1199),
                "'d/e/f' is in 'd/e', which is not valid yet"
            );
            assert_eq!(message_for("d/e/f", 1800), "'d/e/f' has expired");
            assert_eq!(message_for("d/g", 1900), "'d/g' is in 'd', which has expired");
            assert_eq!(message_for("r", 1500), "'r' is revoked");
            assert_eq!(message_for("r/f", 999), "'r/f' is in 'r', which is revoked");
            assert_eq!(message_for("x", 2000), "'x' is in the manifest, which has expired");
        }
    }

    /// The reader keeps the windows of the directories the last object is
    /// in: one that leaves several of them at once inherits none of them,
    /// one whose name starts with that of a directory without being in it
    /// inherits nothing of it, and a directory without a window of its own
    /// between two that have one passes on the window of the outer one.
    #[test]
    fn windows_of_directories() {
        for order in ["", r#","order":"codepoint""#] {
            let root = format!(r#"{{"mediaType":"application/vnd.uapi.16.manifest"{}}}"#, order);
            let bytes = sequence(&[
                &root,
                r#"{"name":"d","type":"dir","validSinceUSec":100,"validUntilUSec":200}"#,
                r#"{"name":"d/e","type":"dir","validSinceUSec":120}"#,
                r#"{"name":"d/e/f"}"#,
                r#"{"name":"m","type":"dir","validUntilUSec":300}"#,
                r#"{"name":"mx"}"#,
                r#"{"name":"n","type":"dir","validUntilUSec":400}"#,
                r#"{"name":"n/o","type":"dir"}"#,
                r#"{"name":"n/o/p","type":"dir","validSinceUSec":150}"#,
                r#"{"name":"n/o/p/q"}"#,
                r#"{"name":"n/r"}"#,
                TRAILER,
            ]);
            let m = read_whole(&bytes).unwrap();
            let problem = |name: &str, now| {
                let object = m.objects.iter().find(|o| o.name().as_str() == name).unwrap();
                object.check_validity(now).err().map(|e| (e.kind(), e.to_string()))
            };
            let not_valid = |kind, message: &str| Some((kind, message.to_string()));
            assert_eq!(
                problem("d/e/f", 110),
                not_valid(ErrorKind::NotYetValid, "'d/e/f' is in 'd/e', which is not valid yet")
            );
            assert_eq!(problem("d/e/f", 130), None);
            assert_eq!(
                problem("d/e/f", 250),
                not_valid(ErrorKind::Expired, "'d/e/f' is in 'd', which has expired")
            );
            // m comes after d/e/f, and is in neither d/e nor d.
            assert_eq!(problem("m", 50), None);
            assert_eq!(problem("m", 250), None);
            // mx is not in m.
            assert_eq!(problem("mx", 350), None);
            // n/o has no window of its own, and n/o/p is in that of n.
            assert_eq!(
                problem("n/o/p/q", 140),
                not_valid(
                    ErrorKind::NotYetValid,
                    "'n/o/p/q' is in 'n/o/p', which is not valid yet"
                )
            );
            assert_eq!(problem("n/o/p/q", 160), None);
            assert_eq!(
                problem("n/o/p/q", 400),
                not_valid(ErrorKind::Expired, "'n/o/p/q' is in 'n', which has expired")
            );
            assert_eq!(problem("n/o", 140), None);
            // n/r is in n, and no longer in n/o/p.
            assert_eq!(problem("n/r", 140), None);
            assert_eq!(
                problem("n/r", 400),
                not_valid(ErrorKind::Expired, "'n/r' is in 'n', which has expired")
            );
        }
    }

    /// The window an object inherits is no field of it: `==` leaves it out,
    /// as an object of another manifest says the same of itself, and it
    /// stays with a new name in the same directory and goes with one in
    /// another directory.
    #[test]
    fn inherited_windows_are_no_fields() {
        let read = |until: u64| {
            let directory = format!(r#"{{"name":"d","type":"dir","validUntilUSec":{}}}"#, until);
            let m = read_whole(&sequence(&[ROOT, &directory, r#"{"name":"d/x"}"#, TRAILER])).unwrap();
            m.objects.into_iter().nth(1).unwrap()
        };
        let (one, other) = (read(100), read(200));
        assert!(one.check_validity(150).is_err() && other.check_validity(150).is_ok());
        assert_eq!(one, other);
        assert!(one.eq_ignore_filled_in(&other));
        let mut renamed = one.clone();
        renamed.set_name(crate::NameBuf::new("d/y").unwrap());
        assert_eq!(
            renamed.check_validity(150).unwrap_err().to_string(),
            "'d/y' is in 'd', which has expired"
        );
        renamed.set_name(crate::NameBuf::new("y").unwrap());
        assert!(renamed.check_validity(150).is_ok());
        renamed.set_name(crate::NameBuf::new("d/x").unwrap());
        assert!(renamed.check_validity(150).is_ok());
    }

    /// A directory that is revoked revokes everything in it, whether it has
    /// a window or not, and a root that is revoked the whole manifest. The
    /// error names the outermost directory that is revoked, or the
    /// manifest, and a revocation counts before any window. An object that
    /// leaves a directory that is revoked, or several at once, is not
    /// revoked, and neither is one whose name starts with that of the
    /// directory without being in it.
    #[test]
    fn revocations_of_directories() {
        let revoked = |message: &str| Some((ErrorKind::Revoked, message.to_string()));
        for order in ["", r#","order":"codepoint""#] {
            let root = format!(r#"{{"mediaType":"application/vnd.uapi.16.manifest"{}}}"#, order);
            let bytes = sequence(&[
                &root,
                r#"{"name":"d","type":"dir","validity":"revoked"}"#,
                r#"{"name":"d/e","type":"dir"}"#,
                r#"{"name":"d/e/f"}"#,
                r#"{"name":"d/w","validSinceUSec":500}"#,
                r#"{"name":"dx"}"#,
                r#"{"name":"m","type":"dir","validUntilUSec":300,"validity":"revoked"}"#,
                r#"{"name":"m/n","type":"dir","validity":"revoked"}"#,
                r#"{"name":"m/n/o"}"#,
                r#"{"name":"p"}"#,
                TRAILER,
            ]);
            let m = read_whole(&bytes).unwrap();
            let problem = |name: &str, now| {
                let object = m.objects.iter().find(|o| o.name().as_str() == name).unwrap();
                object.check_validity(now).err().map(|e| (e.kind(), e.to_string()))
            };
            // d has no window, and revokes what is in it at any time.
            assert_eq!(problem("d/e", 0), revoked("'d/e' is in 'd', which is revoked"));
            assert_eq!(
                problem("d/e/f", u64::MAX),
                revoked("'d/e/f' is in 'd', which is revoked")
            );
            // d/w is revoked before its own window starts.
            assert_eq!(problem("d/w", 100), revoked("'d/w' is in 'd', which is revoked"));
            // dx is not in d.
            assert_eq!(problem("dx", 100), None);
            // m/n/o is in two directories that are revoked, and m/n is
            // revoked itself.
            assert_eq!(problem("m/n/o", 100), revoked("'m/n/o' is in 'm', which is revoked"));
            assert_eq!(problem("m/n", 100), revoked("'m/n' is revoked"));
            // p leaves both at once.
            assert_eq!(problem("p", 100), None);
            assert_eq!(problem("p", 400), None);
            assert_eq!(crate::testing::write_whole(&m).unwrap(), bytes);
        }
        let m = read_whole(&sequence(&[
            r#"{"mediaType":"application/vnd.uapi.16.manifest","validity":"revoked"}"#,
            r#"{"name":"d","type":"dir"}"#,
            r#"{"name":"d/f"}"#,
            TRAILER,
        ]))
        .unwrap();
        assert_eq!(
            m.root.check_validity(0).unwrap_err().to_string(),
            "the manifest is revoked"
        );
        for object in &m.objects {
            let e = object.check_validity(0).map_err(|e| (e.kind(), e.to_string()));
            let message = format!("'{}' is in the manifest, which is revoked", object.name().as_str());
            assert_eq!(e.err(), revoked(&message));
        }
    }

    /// In a manifest that declares no order, a directory that comes again
    /// gives the window of the entries that follow its later record.
    #[test]
    fn windows_of_a_directory_that_comes_again() {
        let m = read_whole(&sequence(&[
            ROOT,
            r#"{"name":"d","type":"dir","validUntilUSec":100}"#,
            r#"{"name":"d/x"}"#,
            r#"{"name":"e"}"#,
            r#"{"name":"d","type":"dir","validUntilUSec":200}"#,
            r#"{"name":"d/y"}"#,
            TRAILER,
        ]))
        .unwrap();
        let (x, y) = (&m.objects[1], &m.objects[4]);
        assert!(x.check_validity(150).is_err() && y.check_validity(150).is_ok());
        assert!(y.check_validity(200).is_err());
    }
}
