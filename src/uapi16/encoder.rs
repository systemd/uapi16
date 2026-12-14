// SPDX-License-Identifier: LGPL-2.1-or-later
//! Writing a manifest record by record: an [`Encoder`] puts the records
//! together, and a [`Writer`] writes them out.
//!
//! [`Writer`]: crate::Writer

use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Write};
use std::num::NonZeroU64;

use serde_core::ser::{Serialize, SerializeMap, Serializer};

use crate::base64::Base64;
use crate::error::{Error, Field, ManifestProblem};
use crate::extension::{ExtensionName, ExtensionValue};
use crate::hex::Hex;
use crate::object::{
    ContentsObject, FileObject, FileSystemIdentity, FilledIn, FlagSet, FlagStates, GptPartition, InodeAttributes,
    InodeType, RootObject, SignatureObject, Validity, ValidityWindow,
};
use crate::record_decoder::{Subject, Vacant, ROOT_RECORD};
use crate::sequence::SequenceCheck;
use crate::wipe::WipedString;
use crate::{
    Complete, Features, FilePath, Name, Order, Sha256, MANIFEST_MEDIA_TYPE, MAX_CONTENTS, MAX_RECORD_SIZE, RECORD_END,
    RECORD_SEPARATOR, SIGNATURE_MEDIA_TYPE, STRING_RULES, TRAILER_MEDIA_TYPE, USER_NAMESPACE,
};

/// The most room for a record that an [`Encoder`] keeps from one record to
/// the next. A larger record takes more, and gives it back once it went
/// out.
pub(crate) const RECORD_CAPACITY: usize = 64 * 1024;

/// How far an encoder has got in the manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// File objects can follow.
    Files,
    /// A signature object was appended. File objects cannot follow.
    Signatures,
    /// The trailer object was appended. Nothing can follow.
    Done,
}

/// Puts a manifest together record by record, and does no I/O.
///
/// [`Encoder::begin`] appends the record of the root file object to a
/// string, [`Encoder::append_file`] the record of a file object and
/// [`Encoder::finish`] that of the trailer object. Whoever calls them sends
/// the records on, each one as it comes or many at once. A [`Writer`] is
/// an encoder whose records go to a [`Write`] one at a time, and writes
/// signature objects as well.
///
/// An encoder checks every object the way a [`Reader`](crate::Reader)
/// does, see [`Writer`], and keeps the name of the last file object for
/// that: at most [`Name::MAX_LEN`] bytes. It keeps room for the record it
/// puts together, and gives back what a record larger than 64 KiB took
/// once it was appended. A method that fails appends nothing, and the
/// encoder goes on as if it had not been called. Nothing can follow the
/// trailer object, so after [`Encoder::finish`] every method fails.
///
/// [`Write`]: std::io::Write
/// [`Writer`]: crate::Writer
#[derive(Debug)]
pub(crate) struct Encoder {
    /// The number of the record that is appended next, or None for an
    /// encoder that starts behind a signed part it did not put together,
    /// see [`Encoder::behind_signed_part`]: it does not know how many
    /// records that has, and its errors name no record.
    pub(crate) next_record_number: Option<u64>,
    stage: Stage,
    /// The check of the file objects so far, which the next one is checked
    /// against.
    sequence_check: SequenceCheck,
    /// The record put together last, with its record separator and its
    /// newline. serde_json writes JSON into an [`io::Write`](std::io::Write),
    /// which a string is not.
    pub(crate) record: Vec<u8>,
}

impl Encoder {
    /// Starts a manifest with the root file object `root`: appends its
    /// record to `text`.
    pub(crate) fn begin(root: &RootObject, text: &mut String) -> Result<Encoder, Error> {
        let mut encoder = Encoder::encode_root(root)?;
        encoder.append_to(text);
        Ok(encoder)
    }

    /// Appends the record of the file object `object` to `text`.
    pub(crate) fn append_file(&mut self, object: &FileObject, text: &mut String) -> Result<(), Error> {
        self.encode_file(object)?;
        self.append_to(text);
        Ok(())
    }

    /// Ends the manifest: appends the record of the trailer object to
    /// `text`.
    pub(crate) fn finish(&mut self, text: &mut String) -> Result<(), Error> {
        self.encode_trailer()?;
        self.append_to(text);
        Ok(())
    }

    /// Appends the record that was put together to `text`.
    fn append_to(&mut self, text: &mut String) {
        text.push_str(std::str::from_utf8(&self.record).expect("serde_json writes UTF-8"));
        self.clear_record();
    }
}

impl Encoder {
    /// An encoder that puts together the record of the root file object
    /// `root` first.
    pub(crate) fn encode_root(root: &RootObject) -> Result<Encoder, Error> {
        let mut encoder = Encoder {
            next_record_number: Some(ROOT_RECORD),
            stage: Stage::Files,
            sequence_check: SequenceCheck::new(root.features, root.order, root.complete),
            record: Vec::new(),
        };
        // In the order a reader finds what is wrong with the record, see
        // Encoder::encode_file(). What is wrong is about the root.
        let subject = Subject::root(Some(ROOT_RECORD));
        encoder
            .write_record(root, subject.in_front())
            .and_then(|()| root.check_strings(subject))
            .and_then(|()| root.check(subject))
            .and_then(|()| encoder.sequence_check.check_root_fields(root, subject))
            .map_err(|e| e.in_record(ROOT_RECORD).named(Name::ROOT.as_str()))?;
        encoder.advance();
        Ok(encoder)
    }

    /// An encoder that starts behind the signed part of a manifest that it
    /// did not put together, which ends with the last file object: it puts
    /// together signature objects and the trailer object, and refuses a
    /// file object as one after a signature object. It knows neither the
    /// features nor the order of the manifest nor which files it lists,
    /// which no object it puts together depends on.
    pub(crate) fn behind_signed_part() -> Encoder {
        Encoder {
            next_record_number: None,
            stage: Stage::Signatures,
            sequence_check: SequenceCheck::new(Features::DEFAULT, None, Complete::Yes),
            record: Vec::new(),
        }
    }

    /// Counts the record that was put together, where the encoder counts.
    fn advance(&mut self) {
        if let Some(next_record_number) = &mut self.next_record_number {
            *next_record_number += 1;
        }
    }

    /// Puts together the record of the file object `object`.
    pub(crate) fn encode_file(&mut self, object: &FileObject) -> Result<(), Error> {
        let record_number = self.next_record_number;
        if self.stage == Stage::Done {
            return Err(Error::data_after_trailer(record_number));
        }
        // An object with more than one fault is refused for the one a
        // reader finds first in its record: a record too large before it
        // is read, then a string its JSON parser refuses or a key it sees
        // twice in an object, a file object after a signature, the values
        // of the fields in the order of their keys, a missing name, a field
        // its inode type does not permit, fields that contradict each
        // other, a directory in a manifest that lists none, a field of a
        // feature the manifest does not record, a symbolic link without its
        // target, gptFlags against the fields of its flags, and where it
        // comes. So the record is put together first. Admitting the object
        // makes it the one the next one is checked against, which comes
        // last. FileObject::check_alone() is the same but for the stage and
        // the admission.
        let subject = Subject::new(object, record_number);
        let encoded = self
            .write_record(object, subject.in_front())
            .and_then(|()| object.check_strings(subject))
            .and_then(|()| match self.stage {
                Stage::Signatures => Err(Error::file_after_signature(record_number)),
                _ => Ok(()),
            })
            .and_then(|()| object.check(subject))
            .and_then(|()| self.sequence_check.check_fields(object, Vacant::NONE, subject))
            .and_then(|()| self.sequence_check.admit(object, record_number));
        if let Err(e) = encoded {
            self.clear_record();
            let e = e.in_record(record_number);
            return Err(if object.name().is_root() {
                e
            } else {
                e.named(object.name().as_str())
            });
        }
        self.advance();
        Ok(())
    }

    /// Puts together the record of the signature object `signature`, and
    /// checks it, but does not count it: [`Encoder::commit_signature`]
    /// does that once the record went out. So a writer that refuses the
    /// record after this, for the number of signature objects, leaves the
    /// encoder as it was: a file object can still follow, and the next
    /// record has the number this one would have had.
    pub(crate) fn put_signature_together(&mut self, signature: &SignatureObject) -> Result<(), Error> {
        let record_number = self.next_record_number;
        if self.stage == Stage::Done {
            return Err(Error::data_after_trailer(record_number));
        }
        let subject = Subject::signature(record_number);
        self.write_record(signature, subject.in_front())
            .and_then(|()| Field::Mechanism.check_string(&signature.mechanism, subject))
            .map_err(|e| {
                self.clear_record();
                e.in_record(record_number)
            })
    }

    /// Counts the record of the signature object that
    /// [`Encoder::put_signature_together`] put together, which went out: no
    /// file object can follow it, and the next record has the next number.
    pub(crate) fn commit_signature(&mut self) {
        self.stage = Stage::Signatures;
        self.advance();
    }

    /// Puts together the record of the trailer object.
    pub(crate) fn encode_trailer(&mut self) -> Result<(), Error> {
        let record_number = self.next_record_number;
        if self.stage == Stage::Done {
            return Err(Error::data_after_trailer(record_number));
        }
        self.write_record(&Trailer, None)
            .map_err(|e| e.in_record(record_number))?;
        self.stage = Stage::Done;
        self.advance();
        Ok(())
    }

    /// Puts together the record of `object`, in place of the one before.
    /// A record larger than [`MAX_RECORD_SIZE`], its record separator
    /// included, is refused, as [`Encoder::put_together`] refuses it.
    fn write_record(&mut self, object: &impl Fields, subject: Option<&dyn fmt::Display>) -> Result<(), Error> {
        let written = Encoder::put_together(&mut self.record, object, subject);
        if written.is_err() {
            self.clear_record();
        }
        written
    }

    /// Puts together the record of `object` in `record`, in place of what
    /// it held. A record larger than [`MAX_RECORD_SIZE`], its record
    /// separator included, is refused, about the object that `subject`
    /// names where it is in no record, see [`Error::record_too_large`].
    fn put_together(
        record: &mut Vec<u8>,
        object: &impl Fields,
        subject: Option<&dyn fmt::Display>,
    ) -> Result<(), Error> {
        record.clear();
        record.push(RECORD_SEPARATOR);
        // The JSON goes in as long as there is room for it and the newline,
        // so that an object far larger than a record is refused before all
        // of it is written. Nothing but that fails.
        let json = Limited {
            record: &mut *record,
            limit: MAX_RECORD_SIZE - 1,
        };
        let mut json = serde_json::Serializer::with_formatter(json, NoRawControls);
        Json(object)
            .serialize(&mut json)
            .map_err(|_| Error::record_too_large(subject))?;
        record.push(RECORD_END);
        Ok(())
    }

    /// Forgets the record that was put together. A record larger than
    /// [`RECORD_CAPACITY`] gives back the room it took beyond that.
    pub(crate) fn clear_record(&mut self) {
        self.record.clear();
        self.record.shrink_to(RECORD_CAPACITY);
    }
}

/// What the JSON of a record is written to: the record, which takes it as
/// long as it is at most `limit` bytes long. A write that would make it
/// longer fails, and writes nothing.
struct Limited<'a> {
    record: &'a mut Vec<u8>,
    limit: usize,
}

impl Write for Limited<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.limit.saturating_sub(self.record.len()) {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        self.record.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// How the JSON of a record is written: compact, as serde_json writes it,
/// which escapes the quote, the backslash and the control characters of C0
/// in a string, as JSON needs it, and with delete and the control
/// characters of C1, U+0080 to U+009F, escaped as well, as `\u007f` and
/// `\u0080` to `\u009f`. JSON takes them as they are, but a terminal takes
/// them as commands, and a manifest ends up on one, such as one that goes to
/// standard output. A name can have those of C1, and a string such as a
/// mechanism any but NUL. The text of an extension value, which is written
/// as it is otherwise, gets them escaped too: JSON text has them only in its
/// strings, where the escape stands for the same character.
struct NoRawControls;

impl serde_json::ser::Formatter for NoRawControls {
    fn write_string_fragment<W: ?Sized + Write>(&mut self, writer: &mut W, fragment: &str) -> io::Result<()> {
        write_without_raw_controls(writer, fragment)
    }

    fn write_raw_fragment<W: ?Sized + Write>(&mut self, writer: &mut W, fragment: &str) -> io::Result<()> {
        write_without_raw_controls(writer, fragment)
    }
}

/// Writes `text`, of a string of JSON or of JSON text, with delete and the
/// control characters of C1 as escapes, see [`NoRawControls`].
fn write_without_raw_controls<W: ?Sized + Write>(writer: &mut W, text: &str) -> io::Result<()> {
    // Delete is the byte 0x7f, and in UTF-8 the characters of C1 are the
    // byte 0xc2 and a second one.
    if !text.bytes().any(|byte| byte == 0x7f || byte == 0xc2) {
        return writer.write_all(text.as_bytes());
    }
    let mut written = 0;
    for (at, c) in text.char_indices() {
        if c == '\u{7f}' || ('\u{80}'..='\u{9f}').contains(&c) {
            writer.write_all(&text.as_bytes()[written..at])?;
            write!(writer, "\\u{:04x}", u32::from(c))?;
            written = at + c.len_utf8();
        }
    }
    writer.write_all(&text.as_bytes()[written..])
}

/// An object of a manifest: what writes its fields.
trait Fields {
    /// The fields a reader filled in, of the object and of the parts it
    /// has, such as its inode attributes. They are not written.
    fn filled_in(&self) -> FilledIn;

    /// Writes the fields into `fields` in the order of their names.
    fn write_fields<M: SerializeMap>(&self, fields: &mut FieldWriter<M>) -> Result<(), M::Error>;
}

/// An object of a manifest as JSON.
struct Json<'a, T>(&'a T);

impl<T: Fields> Serialize for Json<'_, T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut fields = FieldWriter::new(serializer.serialize_map(None)?, self.0.filled_in());
        self.0.write_fields(&mut fields)?;
        fields.end()
    }
}

/// What `T` prints, as a JSON string.
struct Text<T>(T);

impl<T: fmt::Display> Serialize for Text<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.0)
    }
}

/// Writes the fields of an object of a manifest in the order they come,
/// and leaves out every field a reader filled in, whatever the field.
struct FieldWriter<M> {
    map: M,
    /// The fields a reader filled in.
    filled_in: FilledIn,
}

impl<M: SerializeMap> FieldWriter<M> {
    /// Writes the fields of an object into `map`, but none of those of
    /// `filled_in`.
    fn new(map: M, filled_in: FilledIn) -> FieldWriter<M> {
        FieldWriter { map, filled_in }
    }

    /// What is written of `value`, the value of `field`: nothing where a
    /// reader filled the field in.
    fn written<T>(&self, field: Field, value: Option<T>) -> Option<T> {
        value.filter(|_| !self.filled_in.contains(field))
    }

    /// Writes `value`, if there is one, as the field `field`.
    fn put<T: Serialize + ?Sized>(&mut self, field: Field, value: Option<&T>) -> Result<(), M::Error> {
        match self.written(field, value) {
            Some(value) => self.map.serialize_entry(field.as_str(), value),
            None => Ok(()),
        }
    }

    /// Writes the integer `value`, if there is one, as the field `field`.
    fn unsigned(&mut self, field: Field, value: Option<u64>) -> Result<(), M::Error> {
        self.put(field, value.as_ref())
    }

    /// Writes the boolean `value`, if there is one, as the field `field`.
    fn bool(&mut self, field: Field, value: Option<bool>) -> Result<(), M::Error> {
        self.put(field, value.as_ref())
    }

    /// Writes the string `value`, if there is one, as the field `field`.
    fn string(&mut self, field: Field, value: Option<&str>) -> Result<(), M::Error> {
        self.put(field, value)
    }

    /// Writes what `value` prints, if there is a value, as the field
    /// `field`.
    fn display(&mut self, field: Field, value: Option<impl fmt::Display>) -> Result<(), M::Error> {
        self.put(field, value.map(Text).as_ref())
    }

    /// Writes the extension fields `extensions`, in the order of their
    /// names, each value as its text is. They come behind the fields of
    /// the specification, every name of which sorts before them.
    fn extensions<'e>(
        &mut self,
        extensions: impl Iterator<Item = (&'e ExtensionName, &'e ExtensionValue)>,
    ) -> Result<(), M::Error> {
        for (name, value) in extensions {
            self.map.serialize_entry(name.as_str(), value.raw())?;
        }
        Ok(())
    }

    /// Ends the object.
    fn end(self) -> Result<M::Ok, M::Error> {
        self.map.end()
    }
}

impl Field {
    /// Checks `value`, a string in this field of the object `subject`
    /// names: it has none of what the strings of a manifest may not have.
    fn check_string(self, value: &str, subject: Subject<'_>) -> Result<(), Error> {
        if STRING_RULES.admits(value) {
            return Ok(());
        }
        Err(Error::manifest(
            ManifestProblem::InvalidString,
            subject.says(format_args!("'{}' has a NUL or a noncharacter in a string", self)),
        )
        .at(self))
    }
}

// The specification asks generators to leave out a field that is set to
// its default, so that file objects that describe the same file compare
// as equivalent. It recommends leaving out the hash of no data next to
// the size 0, and says that without an encoding the encoded size and
// hash should not be there. They are left out next to the original ones,
// and one that is the only statement of the size or the hash goes out.
// Where a manifest records the feature of a field,
// which it does where an object has the field, an object without it has a
// flag cleared, is not read-only, has a `gptFlags` with only those flags
// set whose fields `gptFlagNoAuto`, `readOnly` and `gptFlagGrowFileSystem`
// are true, and no extended attributes. So these go out only where they
// say more.

impl RootObject {
    /// Checks the root file object as a writer does that begins a manifest
    /// with it, on its own: the size of its record, its strings, its
    /// fields and their features, in the order a reader finds what is
    /// wrong with a record, see [`Encoder::encode_root`]. The error is about
    /// the root, and names no record, since the object is in none yet.
    pub(crate) fn check_alone(&self) -> Result<(), Error> {
        let subject = Subject::root(None);
        Encoder::put_together(&mut Vec::new(), self, subject.in_front())
            .and_then(|()| self.check_strings(subject))
            .and_then(|()| self.check(subject))
            .and_then(|()| {
                SequenceCheck::new(self.features, self.order, self.complete).check_root_fields(self, subject)
            })
            .map_err(|e| e.named(Name::ROOT.as_str()))
    }

    /// Checks that the root file object says no more than a manifest writer
    /// that records `features` lists of the root of a tree: the inode
    /// attributes of the directory, the identity of its file system and the
    /// window of the manifest. The manifest records the features of the
    /// writer, declares the code point order and lists the files of its tree
    /// that the options of the writer say, whatever the root declares of
    /// them. So a root with other features than those of the writer or the
    /// default ones, which a root that lists none has, is refused, and so is
    /// one with a GPT disk UUID, which a tree has none of. The error is
    /// about the root and names no record, as that of
    /// [`RootObject::check_alone`].
    pub(crate) fn check_tree_root(&self, features: Features) -> Result<(), Error> {
        let (field, why) = if ![features, Features::DEFAULT].contains(&self.features) {
            (Field::Features, "lists other features than the manifest writer records")
        } else if self.gpt_disk_uuid.is_some() {
            (
                Field::GptDiskUuid,
                "is not permitted on the root file object of a manifest writer",
            )
        } else {
            return Ok(());
        };
        let message = Subject::root(None).says(format_args!("'{}' {}", field, why));
        Err(Error::manifest(ManifestProblem::FieldNotPermitted, message)
            .at(field)
            .named(Name::ROOT.as_str()))
    }

    /// Checks every string the record of the root file object, which
    /// `subject` names, has, in the order of the keys, for what the strings
    /// of a manifest may not hold.
    fn check_strings(&self, subject: Subject<'_>) -> Result<(), Error> {
        self.inode.check_xattr_strings(subject)?;
        if let Some(label) = &self.file_system.label {
            Field::FsLabel.check_string(label, subject)?;
        }
        self.inode.check_owner_strings(subject)
    }

    /// Checks the root file object, which `subject` names, as a reader
    /// does: the value of every field, in the order of the keys, and the
    /// fields against each other.
    fn check(&self, subject: Subject<'_>) -> Result<(), Error> {
        let inode = &self.inode;
        inode.check_xattr_names(subject)?;
        if let Some(label) = &self.file_system.label {
            FileSystemIdentity::check_label(label, subject)?;
        }
        if let Some(gid) = inode.gid() {
            FileObject::check_id(Field::Gid, u64::from(gid), subject)?;
        }
        if let Some(name) = inode.group_name() {
            FileObject::check_owner_name(Field::GroupName, name, subject)?;
        }
        if let Some(nsec) = inode.mtime_nsec() {
            FileObject::check_number(Field::MtimeNsec, nsec, subject)?;
        }
        if let Some(uid) = inode.uid() {
            FileObject::check_id(Field::Uid, u64::from(uid), subject)?;
        }
        if let Some(name) = inode.user_name() {
            FileObject::check_owner_name(Field::UserName, name, subject)?;
        }
        self.validity_window.check_values(subject)?;
        self.check_consistency(subject)
    }
}

/// The root file object has the media type of a manifest, and neither a
/// name nor a type: it is a directory.
impl Fields for RootObject {
    fn filled_in(&self) -> FilledIn {
        RootObject::filled_in(self)
    }

    fn write_fields<M: SerializeMap>(&self, fields: &mut FieldWriter<M>) -> Result<(), M::Error> {
        let inode = &self.inode;
        let identity = &self.file_system;
        let incomplete = (self.complete != Complete::Yes).then_some(self.complete);
        fields.string(Field::Complete, incomplete.map(Complete::as_str))?;
        inode.write_xattrs(fields)?;
        fields.display(Field::FatSerial, identity.fat_serial)?;
        let listed = (self.features != Features::DEFAULT).then_some(self.features);
        fields.put(Field::Features, listed.map(FeatureNames).as_ref())?;
        for field in inode.flags().fields_set() {
            fields.bool(field, Some(true))?;
        }
        fields.string(Field::FsLabel, identity.label.as_deref())?;
        fields.display(Field::FsUuid, identity.uuid)?;
        fields.unsigned(Field::Gid, inode.gid().map(u64::from))?;
        fields.display(Field::GptDiskUuid, self.gpt_disk_uuid)?;
        fields.string(Field::GroupName, inode.group_name())?;
        fields.unsigned(Field::MtimeNsec, inode.mtime_nsec())?;
        fields.string(Field::MediaType, Some(MANIFEST_MEDIA_TYPE))?;
        fields.unsigned(Field::Mode, inode.mode().map(|mode| u64::from(mode.bits())))?;
        fields.string(Field::Order, self.order.map(Order::as_str))?;
        fields.bool(Field::ReadOnly, inode.read_only().filter(|&read_only| read_only))?;
        fields.unsigned(Field::Uid, inode.uid().map(u64::from))?;
        fields.string(Field::UserName, inode.user_name())?;
        self.validity_window.write_fields(fields)?;
        fields.extensions(self.extensions())
    }
}

/// The names of the features a manifest records, as `features` has them.
struct FeatureNames(Features);

impl Serialize for FeatureNames {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.names())
    }
}

impl FileObject {
    /// Checks the object on its own, as a writer does in a manifest that
    /// records `features`, declares the order `order` and lists the files
    /// that `complete` says: all but where it comes, which depends on the
    /// objects before it.
    /// That is the size of its record, its strings, its fields and their
    /// features, in the order a reader finds what is wrong with a record,
    /// see [`Encoder::encode_file`]. The error names the object, which is in
    /// no record yet.
    pub(crate) fn check_alone(&self, features: Features, order: Order, complete: Complete) -> Result<(), Error> {
        let subject = Subject::new(self, None);
        let sequence_check = SequenceCheck::new(features, Some(order), complete);
        Encoder::put_together(&mut Vec::new(), self, subject.in_front())
            .and_then(|()| self.check_strings(subject))
            .and_then(|()| self.check(subject))
            .and_then(|()| sequence_check.check_fields(self, Vacant::NONE, subject))
            .map_err(|e| match self.name().is_root() {
                true => e,
                false => e.named(self.name().as_str()),
            })
    }

    /// Checks every string the record of the object, which `subject`
    /// names, has, in the order of the keys, for what the strings of a
    /// manifest may not hold.
    fn check_strings(&self, subject: Subject<'_>) -> Result<(), Error> {
        for contents in self.contents() {
            contents.check_strings(subject)?;
        }
        self.inode().check_xattr_strings(subject)?;
        if let Some(label) = self.gpt().and_then(|gpt| gpt.label.as_deref()) {
            Field::GptLabel.check_string(label, subject)?;
        }
        self.inode().check_owner_strings(subject)
    }

    /// Checks the object, which `subject` names, as a reader does: the
    /// value of every field in the order of the keys, each contents
    /// object's fields against each other right after its values, the
    /// name, the fields its inode type permits and the fields against each
    /// other. Unlike a reader it fills nothing in.
    fn check(&self, subject: Subject<'_>) -> Result<(), Error> {
        if self.contents().len() > MAX_CONTENTS {
            return Err(Error::too_many_contents(subject));
        }
        // What each contents object says of its data. The check of the
        // object below takes it from here, so that no literal is hashed
        // twice.
        let mut contents_data = Vec::with_capacity(self.contents().len());
        for contents in self.contents() {
            contents.check(subject)?;
            contents_data.push(contents.check_consistency(subject)?);
        }
        let inode = self.inode();
        inode.check_xattr_names(subject)?;
        if let Some(gid) = inode.gid() {
            FileObject::check_id(Field::Gid, u64::from(gid), subject)?;
        }
        if let Some(label) = self.gpt().and_then(|gpt| gpt.label.as_deref()) {
            GptPartition::check_label(label, subject)?;
        }
        if let Some(name) = inode.group_name() {
            FileObject::check_owner_name(Field::GroupName, name, subject)?;
        }
        let numbers = [
            (Field::MtimeNsec, inode.mtime_nsec()),
            (Field::Major, self.major()),
            (Field::Minor, self.minor()),
            (Field::Size, self.size()),
        ];
        for (field, number) in numbers {
            if let Some(number) = number {
                FileObject::check_number(field, number, subject)?;
            }
        }
        if let Some(uid) = inode.uid() {
            FileObject::check_id(Field::Uid, u64::from(uid), subject)?;
        }
        if let Some(name) = inode.user_name() {
            FileObject::check_owner_name(Field::UserName, name, subject)?;
        }
        self.validity_window().check_values(subject)?;
        if self.name().is_root() {
            return Err(Error::no_name());
        }
        self.check_permitted_fields(Vacant::NONE, subject)?;
        // The contents objects were checked above. This is for what
        // follows from them.
        self.check_consistency(subject, contents_data.iter().copied())?;
        Ok(())
    }

    /// Writes the fields of the flags that are set, of the DOS attributes
    /// and of the inode flags. In the order of their names the two kinds
    /// mix, so the fields of the two, each kind in that order, are merged.
    fn write_flags<M: SerializeMap>(&self, fields: &mut FieldWriter<M>) -> Result<(), M::Error> {
        let mut dos = self.dos_flags().fields_set();
        let mut inode = self.inode().flags().fields_set();
        let (mut next_dos, mut next_inode) = (dos.next(), inode.next());
        loop {
            let field = match (next_dos, next_inode) {
                (Some(first), Some(second)) if second.as_str() < first.as_str() => {
                    next_inode = inode.next();
                    second
                }
                (Some(first), _) => {
                    next_dos = dos.next();
                    first
                }
                (None, Some(second)) => {
                    next_inode = inode.next();
                    second
                }
                (None, None) => return Ok(()),
            };
            fields.bool(field, Some(true))?;
        }
    }
}

impl Fields for FileObject {
    fn filled_in(&self) -> FilledIn {
        FileObject::filled_in(self)
    }

    fn write_fields<M: SerializeMap>(&self, fields: &mut FieldWriter<M>) -> Result<(), M::Error> {
        let inode = self.inode();
        let gpt = self.gpt();
        let contents = (!self.contents().is_empty()).then_some(ContentsList(self.contents()));
        fields.put(Field::Contents, contents.as_ref())?;
        inode.write_xattrs(fields)?;
        self.write_flags(fields)?;
        fields.unsigned(Field::Gid, inode.gid().map(u64::from))?;
        fields.bool(
            Field::GptFlagGrowFileSystem,
            gpt.and_then(|gpt| gpt.flag_grow_file_system).filter(|&set| set),
        )?;
        fields.bool(
            Field::GptFlagNoAuto,
            gpt.and_then(|gpt| gpt.flag_no_auto).filter(|&set| set),
        )?;
        let default_flags = self.default_gpt_flags();
        fields.unsigned(
            Field::GptFlags,
            gpt.and_then(|gpt| gpt.flags).filter(|&flags| flags != default_flags),
        )?;
        fields.string(Field::GptLabel, gpt.and_then(|gpt| gpt.label.as_deref()))?;
        fields.display(Field::GptTypeUuid, gpt.and_then(|gpt| gpt.type_uuid))?;
        fields.display(Field::GptUuid, gpt.and_then(|gpt| gpt.uuid))?;
        fields.string(Field::GroupName, inode.group_name())?;
        fields.unsigned(Field::InodeToken, self.inode_token().map(NonZeroU64::get))?;
        fields.unsigned(Field::MtimeNsec, inode.mtime_nsec())?;
        fields.unsigned(Field::Major, self.major())?;
        fields.unsigned(Field::Minor, self.minor())?;
        fields.unsigned(Field::Mode, inode.mode().map(|mode| u64::from(mode.bits())))?;
        fields.string(Field::Name, (!self.name().is_root()).then_some(self.name().as_str()))?;
        fields.bool(Field::ReadOnly, inode.read_only().filter(|&read_only| read_only))?;
        let size = fields.written(Field::Size, self.size());
        let sha256 = fields.written(Field::Sha256, self.sha256());
        fields.display(Field::Sha256, sha256.filter(|sha256| !sha256.implied_by(size)))?;
        fields.unsigned(Field::Size, size)?;
        // The specification implies the type of a regular file.
        let inode_type = Some(self.inode_type()).filter(|&inode_type| inode_type != InodeType::Regular);
        fields.string(Field::Type, inode_type.map(InodeType::as_str))?;
        fields.unsigned(Field::Uid, inode.uid().map(u64::from))?;
        fields.string(Field::UserName, inode.user_name())?;
        self.validity_window().write_fields(fields)?;
        fields.extensions(self.extensions())
    }
}

/// The contents objects of a file object, as `contents` has them.
struct ContentsList<'a>(&'a [ContentsObject]);

impl Serialize for ContentsList<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter().map(Json))
    }
}

impl InodeAttributes {
    /// The names of the extended attributes, in the order they are
    /// written.
    fn xattr_names(&self) -> impl Iterator<Item = &String> {
        self.user_xattr_map().into_iter().flat_map(BTreeMap::keys)
    }

    /// Checks the names of the extended attributes of the object `subject`
    /// names for what the strings of a manifest may not hold.
    fn check_xattr_strings(&self, subject: Subject<'_>) -> Result<(), Error> {
        self.xattr_names()
            .try_for_each(|name| Field::ExtendedAttributes.check_string(name, subject))
    }

    /// Checks `groupName` and `userName`, in that order, for what the
    /// strings of a manifest may not hold.
    fn check_owner_strings(&self, subject: Subject<'_>) -> Result<(), Error> {
        if let Some(name) = self.group_name() {
            Field::GroupName.check_string(name, subject)?;
        }
        if let Some(name) = self.user_name() {
            Field::UserName.check_string(name, subject)?;
        }
        Ok(())
    }

    /// Checks the names of the extended attributes as a reader does.
    fn check_xattr_names(&self, subject: Subject<'_>) -> Result<(), Error> {
        self.xattr_names()
            .try_for_each(|name| FileObject::check_xattr_name(name, subject))
    }

    /// Writes `extendedAttributes`, unless there are none.
    fn write_xattrs<M: SerializeMap>(&self, fields: &mut FieldWriter<M>) -> Result<(), M::Error> {
        let attributes = self.user_xattr_map().filter(|attributes| !attributes.is_empty());
        fields.put(Field::ExtendedAttributes, attributes.map(XattrNamespaces).as_ref())
    }
}

/// The extended attributes of a file, as `extendedAttributes` has them:
/// all of them in the `user` namespace.
struct XattrNamespaces<'a>(&'a BTreeMap<String, Vec<u8>>);

impl Serialize for XattrNamespaces<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut namespaces = serializer.serialize_map(Some(1))?;
        let attributes = self.0.iter().map(|(name, value)| (name, XattrValue(value)));
        namespaces.serialize_entry(USER_NAMESPACE, &Members(attributes))?;
        namespaces.end()
    }
}

/// The value of an extended attribute: text if it is a string a manifest
/// can have, and Base64 otherwise.
struct XattrValue<'a>(&'a [u8]);

impl Serialize for XattrValue<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut value = serializer.serialize_map(Some(1))?;
        match std::str::from_utf8(self.0) {
            Ok(text) if STRING_RULES.admits(text) => value.serialize_entry(Field::Text.as_str(), text)?,
            _ => value.serialize_entry(Field::Base64.as_str(), &Text(Base64(self.0)))?,
        }
        value.end()
    }
}

/// The keys and the values of a JSON object, which an iterator hands out
/// once.
struct Members<I>(I);

impl<K: Serialize, V: Serialize, I: Iterator<Item = (K, V)> + Clone> Serialize for Members<I> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_map(self.0.clone())
    }
}

impl<F: FlagSet> FlagStates<F> {
    /// The fields of the flags that are set, in the order of their names.
    fn fields_set(self) -> impl Iterator<Item = Field> {
        F::FIELDS
            .iter()
            .filter(move |&&(flag, _, _)| self.get(flag) == Some(true))
            .map(|&(_, field, _)| field)
    }
}

impl ValidityWindow {
    /// Checks the values of the window, of the object `subject` names, as a
    /// reader does: `validUntilUSec` is any time but the largest, see
    /// [`FileObject::check_number`].
    fn check_values(&self, subject: Subject<'_>) -> Result<(), Error> {
        match self.valid_until_usec {
            Some(usec) => FileObject::check_number(Field::ValidUntilUsec, usec, subject).map(drop),
            None => Ok(()),
        }
    }

    /// Writes the fields of the window in the order of their names, which
    /// are the last ones of the root file object and of a file object. A
    /// `validSinceUSec` of 0 and a `validity` of good are what the
    /// specification implies.
    fn write_fields<M: SerializeMap>(&self, fields: &mut FieldWriter<M>) -> Result<(), M::Error> {
        fields.unsigned(
            Field::ValidSinceUsec,
            Some(self.valid_since_usec).filter(|&since| since != 0),
        )?;
        fields.unsigned(Field::ValidUntilUsec, self.valid_until_usec)?;
        let validity = Some(self.validity).filter(|&validity| validity != Validity::Good);
        fields.string(Field::Validity, validity.map(Validity::as_str))
    }
}

impl ContentsObject {
    /// Checks every string of the contents object, one of those of the
    /// file object `subject` names, in the order of the keys, for what the
    /// strings of a manifest may not hold, and its header fields for two of
    /// the same name, which a JSON parser refuses as a key given twice.
    fn check_strings(&self, subject: Subject<'_>) -> Result<(), Error> {
        if let Some(encoding) = &self.encoding {
            Field::Encoding.check_string(encoding, subject)?;
        }
        // The header fields go out in the order of their names, and a JSON
        // parser refuses a name it saw before in the same object.
        let mut previous: Option<&str> = None;
        for (name, value) in self.sorted_headers() {
            Field::HttpHeaders.check_string(name, subject)?;
            if previous == Some(name) {
                return Err(Error::manifest(
                    ManifestProblem::DuplicateKey,
                    subject.says(format_args!(
                        "HTTP header field '{}' is given twice",
                        name.escape_debug()
                    )),
                )
                .at(Field::HttpHeaders));
            }
            Field::HttpHeaders.check_string(value, subject)?;
            previous = Some(name);
        }
        match self.url() {
            Some(url) => Field::Url.check_string(url, subject),
            None => Ok(()),
        }
    }

    /// Checks the contents object, one of those of the file object
    /// `subject` names, as a reader does: the value of every field, in the
    /// order of the keys. [`ContentsObject::check_consistency`] checks the
    /// fields against each other.
    fn check(&self, subject: Subject<'_>) -> Result<(), Error> {
        // Without an encoding the encoded size does not go out next to an
        // original one, see write_fields() below, and a reader finds the
        // original one.
        let original_size = self
            .original_size
            .filter(|_| !self.filled_in.contains(Field::OriginalSize));
        let encoded_size = self
            .encoded_size
            .filter(|_| self.encoding.is_some() || original_size.is_none());
        if let Some(size) = encoded_size {
            FileObject::check_number(Field::EncodedSize, size, subject)?;
        }
        if let Some(encoding) = &self.encoding {
            ContentsObject::check_encoding(encoding, subject)?;
        }
        // A reader checks the header fields in the order they are written.
        if !self.http_headers.is_empty() {
            ContentsObject::check_headers(self.sorted_headers(), subject)?;
        }
        if let Some(size) = original_size {
            FileObject::check_number(Field::OriginalSize, size, subject)?;
        }
        match self.url() {
            Some(url) => ContentsObject::check_url(url, subject),
            None => Ok(()),
        }
    }

    /// Checks every value of the contents object, one of those of the file
    /// object `subject` names, as a reader does: its strings, see
    /// [`ContentsObject::check_strings`], and the value of every field, see
    /// [`ContentsObject::check`]. [`ContentsObject::check_consistency`]
    /// checks the fields against each other.
    pub(crate) fn check_values(&self, subject: Subject<'_>) -> Result<(), Error> {
        self.check_strings(subject)?;
        self.check(subject)
    }

    /// The header fields in the order of their names, which is the order
    /// they are written in.
    fn sorted_headers(&self) -> Vec<&(String, WipedString)> {
        let mut headers: Vec<&(String, WipedString)> = self.http_headers.iter().collect();
        headers.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
        headers
    }
}

/// Of the sizes and hashes a contents object leaves out what a reader
/// filled in, the hash of no data next to the size 0, and without an
/// encoding the encoded size and hash where the original ones say the
/// same. A reader fills them in again.
impl Fields for ContentsObject {
    fn filled_in(&self) -> FilledIn {
        ContentsObject::filled_in(self)
    }

    fn write_fields<M: SerializeMap>(&self, fields: &mut FieldWriter<M>) -> Result<(), M::Error> {
        let original_size = fields.written(Field::OriginalSize, self.original_size);
        let original_sha256 = fields
            .written(Field::OriginalSha256, self.original_sha256.as_ref())
            .filter(|sha256| !sha256.implied_by(original_size));
        let mut encoded_size = fields.written(Field::EncodedSize, self.encoded_size);
        let mut encoded_sha256 = fields
            .written(Field::EncodedSha256, self.encoded_sha256.as_ref())
            .filter(|sha256| !sha256.implied_by(encoded_size));
        if self.encoding.is_none() {
            // The data is stored as it is, so the original size and hash
            // are the encoded ones. The size 0 says the hash too.
            if original_size.is_some() {
                encoded_size = None;
            }
            if original_sha256.is_some() || original_size == Some(0) {
                encoded_sha256 = None;
            }
        }
        fields.display(Field::EncodedSha256, encoded_sha256)?;
        fields.unsigned(Field::EncodedSize, encoded_size)?;
        fields.string(Field::Encoding, self.encoding.as_deref())?;
        fields.string(Field::File, self.file().map(FilePath::as_str))?;
        let headers = Some(self.sorted_headers()).filter(|headers| !headers.is_empty());
        let headers = headers.map(|headers| Members(headers.into_iter().map(|(name, value)| (name, value.as_str()))));
        fields.put(Field::HttpHeaders, headers.as_ref())?;
        fields.display(Field::Literal, self.literal().map(Base64))?;
        // The specification implies an offset of 0.
        fields.unsigned(Field::Offset, Some(self.offset).filter(|&offset| offset != 0))?;
        fields.display(Field::OriginalSha256, original_sha256)?;
        fields.unsigned(Field::OriginalSize, original_size)?;
        fields.string(Field::Url, self.url())?;
        fields.extensions(self.extensions())
    }
}

impl Sha256 {
    /// Whether the size `size` says the hash: it is 0, and the hash is
    /// the hash of no data.
    fn implied_by(&self, size: Option<u64>) -> bool {
        size == Some(0) && *self == Sha256::EMPTY
    }
}

impl Fields for SignatureObject {
    fn filled_in(&self) -> FilledIn {
        FilledIn::default()
    }

    fn write_fields<M: SerializeMap>(&self, fields: &mut FieldWriter<M>) -> Result<(), M::Error> {
        fields.display(Field::Data, self.data.as_deref().map(Base64))?;
        fields.display(Field::Key, self.key.as_deref().map(Hex))?;
        fields.string(Field::Mechanism, Some(&self.mechanism))?;
        fields.string(Field::MediaType, Some(SIGNATURE_MEDIA_TYPE))?;
        fields.extensions(self.extensions())
    }
}

/// The trailer object, which ends a manifest.
struct Trailer;

impl Fields for Trailer {
    fn filled_in(&self) -> FilledIn {
        FilledIn::default()
    }

    fn write_fields<M: SerializeMap>(&self, fields: &mut FieldWriter<M>) -> Result<(), M::Error> {
        fields.string(Field::MediaType, Some(TRAILER_MEDIA_TYPE))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorKind;
    use crate::object::{ContentsLocation, DosFlags, FatSerial, InodeFlags, Mode, Uuid};
    use crate::testing::{
        begun, begun_with_tee, directory, everything, json, manifest, name, path, read_whole, record, recording_all,
        sequence, unordered_root, write_whole, written, Whole, EMPTY, HELLO, QUARRY, ROOT, SIGNATURE, TRAILER, WORLD,
    };
    use crate::{NameBuf, Reader, Sha256};
    use std::collections::BTreeMap;

    /// What `systemd-manifest` writes, see the manifests in tests/fixtures:
    /// the same objects give the same records.
    #[test]
    fn writes_records_the_way_systemd_does() {
        // What systemd-manifest writes with --field=default,+mtime, with
        // the features and the order the specification has since: compact,
        // keys sorted, numbers in decimal. A manifest that records extended
        // attributes needs no empty namespace for a file that has none.
        let mut root = RootObject {
            features: Features::from_names([
                "device",
                "gid",
                "hardlink",
                "mode",
                "mtime",
                "sha256",
                "size",
                "symlink",
                "uid",
                "user-xattr",
            ])
            .unwrap(),
            order: Some(Order::Codepoint),
            ..RootObject::default()
        };
        root.inode.set_user_xattrs(Some(BTreeMap::new()));
        root.inode.set_gid(Some(1000));
        root.inode.set_mtime_nsec(Some(1_699_999_000_000_000_000));
        root.inode.set_mode(Some(Mode::new(0o775).unwrap()));
        root.inode.set_uid(Some(1000));
        let owned_directory = |name_of: &str| {
            let mut owned = directory(name_of);
            owned.inode_mut().set_user_xattrs(Some(BTreeMap::new()));
            owned.inode_mut().set_gid(Some(1000));
            owned.inode_mut().set_mtime_nsec(Some(1_699_999_000_000_000_000));
            owned.inode_mut().set_mode(Some(Mode::new(0o775).unwrap()));
            owned.inode_mut().set_uid(Some(1000));
            owned
        };
        let mut file = FileObject::new(name("EFI/BOOT/BOOTX64.EFI"));
        file.inode_mut().set_user_xattrs(Some(BTreeMap::new()));
        file.inode_mut().set_gid(Some(1000));
        file.inode_mut().set_mtime_nsec(Some(1_700_000_000_000_000_000));
        file.inode_mut().set_mode(Some(Mode::new(0o664).unwrap()));
        file.set_sha256(
            "608047e995ccddf55441b8ed783ac49c780b9a911aa655f47d3a4c174748f86b"
                .parse()
                .ok(),
        );
        file.set_size(Some(4096));
        file.inode_mut().set_uid(Some(1000));
        let records = written(&root, |writer| {
            writer.write_file(&owned_directory("EFI")).unwrap();
            writer.write_file(&owned_directory("EFI/BOOT")).unwrap();
            writer.write_file(&file).unwrap();
        });
        assert_eq!(
            records,
            [
                concat!(
                    r#"{"features":["device","gid","hardlink","mode","mtime","sha256","size","symlink","uid","#,
                    r#""user-xattr"],"gid":1000,"mTimeNSec":1699999000000000000,"#,
                    r#""mediaType":"application/vnd.uapi.16.manifest","mode":509,"order":"codepoint","uid":1000}"#
                ),
                r#"{"gid":1000,"mTimeNSec":1699999000000000000,"mode":509,"name":"EFI","type":"dir","uid":1000}"#,
                concat!(
                    r#"{"gid":1000,"mTimeNSec":1699999000000000000,"mode":509,"name":"EFI/BOOT","type":"dir","#,
                    r#""uid":1000}"#
                ),
                concat!(
                    r#"{"gid":1000,"mTimeNSec":1700000000000000000,"#,
                    r#""mode":436,"name":"EFI/BOOT/BOOTX64.EFI","#,
                    r#""sha256":"608047e995ccddf55441b8ed783ac49c780b9a911aa655f47d3a4c174748f86b","#,
                    r#""size":4096,"uid":1000}"#
                ),
                TRAILER,
            ]
        );
        // A symbolic link with its target, a file with an attribute, the
        // names of one hard-linked file.
        let mut link = FileObject::new(name("link"));
        link.set_inode_type(InodeType::Symlink);
        link.put_contents(vec![ContentsObject::new(ContentsLocation::Literal(b"a.txt".to_vec()))]);
        link.inode_mut().set_gid(Some(1000));
        link.inode_mut().set_group_name(Some("brauner".into()));
        link.set_size(Some(5));
        link.inode_mut().set_user_name(Some("brauner".into()));
        assert_eq!(
            record(&link),
            concat!(
                r#"{"contents":[{"literal":"YS50eHQ="}],"gid":1000,"groupName":"brauner","name":"link","#,
                r#""size":5,"type":"lnk","userName":"brauner"}"#
            )
        );
        let mut noted = FileObject::new(name("a.txt"));
        noted.inode_mut().set_user_xattrs(Some(BTreeMap::from([(
            "comment".to_string(),
            b"set by make-fixtures".to_vec(),
        )])));
        assert_eq!(
            record(&noted),
            r#"{"extendedAttributes":{"user":{"comment":{"text":"set by make-fixtures"}}},"name":"a.txt"}"#
        );
        let mut linked = FileObject::new(name("sub/hl_a"));
        linked.set_inode_token(NonZeroU64::new(1));
        linked.set_size(Some(11));
        assert_eq!(record(&linked), r#"{"inodeToken":1,"name":"sub/hl_a","size":11}"#);
        let mut fifo = FileObject::new(name("sub/fifo"));
        fifo.set_inode_type(InodeType::Fifo);
        assert_eq!(record(&fifo), r#"{"name":"sub/fifo","type":"fifo"}"#);
        // The least a manifest and an object are.
        assert_eq!(record(&FileObject::new(name("x"))), r#"{"name":"x"}"#);
        let empty = begun(Vec::new(), &unordered_root()).unwrap().finish().unwrap();
        assert_eq!(empty, sequence(&[ROOT, TRAILER]));
    }

    /// Where a manifest records the feature of a field, an object without
    /// the field says what the field's default is. The writer leaves those
    /// fields out, and a reader reads back what they said.
    #[test]
    fn leaves_out_what_the_features_imply() {
        let mut object = FileObject::new(name("x"));
        object.set_flag_hidden(Some(false));
        object.inode_mut().set_flag_no_dump(Some(false));
        object.inode_mut().set_read_only(Some(false));
        object.inode_mut().set_user_xattrs(Some(BTreeMap::new()));
        object.set_gpt(Some(GptPartition {
            flags: Some(0),
            flag_no_auto: Some(false),
            flag_grow_file_system: Some(false),
            ..GptPartition::default()
        }));
        assert_eq!(record(&object), r#"{"name":"x"}"#);
        let (root, _) = recording_all();
        let whole = Whole {
            root,
            objects: vec![object.clone()],
            signatures: Vec::new(),
        };
        let read = read_whole(&write_whole(&whole).unwrap()).unwrap().objects.remove(0);
        assert_eq!(read.dos_flags().get(DosFlags::HIDDEN), Some(false));
        assert_eq!(read.inode().flags().get(InodeFlags::NO_DUMP), Some(false));
        assert_eq!(read.inode().read_only(), Some(false));
        assert_eq!(read.inode().user_xattr_map(), Some(&BTreeMap::new()));
        // A reader fills the flags of the partition in again, which the
        // manifest says are cleared.
        let gpt = read.gpt().unwrap();
        assert_eq!(
            (gpt.flags(), gpt.flag_no_auto(), gpt.flag_grow_file_system()),
            (Some(0), Some(false), Some(false))
        );
        assert!(read.filled_in().contains(Field::GptFlagNoAuto));
        // What a manifest does not record, an object cannot have, whatever
        // it says.
        let mut writer = begun(Vec::new(), &RootObject::default()).unwrap();
        let e = writer.write_file(&object).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Manifest(ManifestProblem::UnlistedFeature));
    }

    /// Where a manifest records `gpt-flags`, an object without `gptFlags`
    /// has only those flags set whose fields `gptFlagNoAuto`,
    /// `gptFlagGrowFileSystem` and `readOnly` are true. The writer leaves
    /// out a `gptFlags` that has just those, and writes one that has
    /// others. A reader reads back the same flags, filled in where the
    /// writer left them out.
    #[test]
    fn leaves_out_gpt_flags_that_follow_their_fields() {
        let (no_auto, grow) = (GptPartition::FLAG_NO_AUTO, GptPartition::FLAG_GROW_FILE_SYSTEM);
        let read_only = GptPartition::FLAG_READ_ONLY;
        let (root, _) = recording_all();
        // The three fields, gptFlags, and whether the writer writes it.
        for ([no_auto_field, grow_field, read_only_field], flags, writes) in [
            ([None, None, None], 0, false),
            ([Some(false), Some(false), Some(false)], 0, false),
            ([Some(true), None, None], no_auto, false),
            ([None, Some(true), None], grow, false),
            ([None, None, Some(true)], read_only, false),
            ([Some(true), Some(true), Some(true)], no_auto | grow | read_only, false),
            ([None, None, None], 1, true),
            ([None, None, Some(true)], read_only | 1, true),
            ([Some(true), Some(true), Some(false)], no_auto | grow | (1 << 48), true),
        ] {
            let mut object = FileObject::new(name("x"));
            object.set_gpt(Some(GptPartition {
                flags: Some(flags),
                flag_no_auto: no_auto_field,
                flag_grow_file_system: grow_field,
                ..GptPartition::default()
            }));
            object.inode_mut().set_read_only(read_only_field);
            let text = record(&object);
            assert_eq!(text.contains(r#""gptFlags""#), writes, "{}", text);
            let whole = Whole {
                root: root.clone(),
                objects: vec![object],
                signatures: Vec::new(),
            };
            let read = read_whole(&write_whole(&whole).unwrap()).unwrap().objects.remove(0);
            assert_eq!(read.gpt().and_then(GptPartition::flags), Some(flags), "{}", text);
            assert_eq!(read.filled_in().contains(Field::GptFlags), !writes, "{}", text);
        }
        // A gptFlags that a reader filled in has the value one that a
        // caller sets has, and only `==` tells them apart. Both go out as
        // the read-only file alone.
        let root = concat!(
            r#"{"features":["gpt-flags","read-only"],"#,
            r#""mediaType":"application/vnd.uapi.16.manifest"}"#
        );
        let bytes = sequence(&[root, r#"{"name":"x","readOnly":true}"#, TRAILER]);
        let m = read_whole(&bytes).unwrap();
        let mut set = FileObject::new(name("x"));
        set.inode_mut().set_read_only(Some(true));
        set.set_gpt(Some(GptPartition {
            flags: Some(read_only),
            ..GptPartition::default()
        }));
        assert!(set.eq_ignore_filled_in(&m.objects[0]) && set != m.objects[0]);
        assert_eq!(write_whole(&m).unwrap(), bytes);
        let whole = Whole {
            root: m.root.clone(),
            objects: vec![set],
            signatures: Vec::new(),
        };
        assert_eq!(write_whole(&whole).unwrap(), bytes);
    }

    /// What a reader makes of `gptFlags` and of the fields of its flags,
    /// and what a writer writes back: two fields that are true, a field
    /// that is false, a `gptFlags` of null next to a field that is true,
    /// and a `gptFlags` with the flag of a field whose feature the manifest
    /// does not record, which no field gives, so that it goes out.
    #[test]
    fn writes_back_gpt_flags_as_read() {
        let (no_auto, read_only) = (GptPartition::FLAG_NO_AUTO, GptPartition::FLAG_READ_ONLY);
        let all = concat!(
            r#"{"features":["gpt-flag-grow-file-system","gpt-flag-no-auto","gpt-flags","read-only"],"#,
            r#""mediaType":"application/vnd.uapi.16.manifest"}"#
        );
        let only = r#"{"features":["gpt-flags"],"mediaType":"application/vnd.uapi.16.manifest"}"#;
        let both = format!(
            r#"{{"gptFlagNoAuto":true,"gptFlags":{},"name":"x","readOnly":true}}"#,
            no_auto | read_only
        );
        let read_only_alone = format!(r#"{{"gptFlags":{},"name":"x"}}"#, read_only);
        // The features, the record, the flags a reader reads, whether it
        // filled them in, and the record a writer writes back.
        for (root, record, flags, filled_in, written) in [
            (
                all,
                r#"{"gptFlagNoAuto":true,"name":"x","readOnly":true}"#,
                no_auto | read_only,
                true,
                r#"{"gptFlagNoAuto":true,"name":"x","readOnly":true}"#,
            ),
            (
                all,
                both.as_str(),
                no_auto | read_only,
                false,
                r#"{"gptFlagNoAuto":true,"name":"x","readOnly":true}"#,
            ),
            (
                all,
                r#"{"gptFlagGrowFileSystem":false,"gptFlagNoAuto":true,"name":"x"}"#,
                no_auto,
                true,
                r#"{"gptFlagNoAuto":true,"name":"x"}"#,
            ),
            (
                all,
                r#"{"gptFlags":null,"name":"x","readOnly":true}"#,
                read_only,
                true,
                r#"{"name":"x","readOnly":true}"#,
            ),
            (
                only,
                read_only_alone.as_str(),
                read_only,
                false,
                read_only_alone.as_str(),
            ),
        ] {
            let m = read_whole(&sequence(&[root, record, TRAILER])).unwrap();
            let read = &m.objects[0];
            assert_eq!(read.gpt().and_then(GptPartition::flags), Some(flags), "{}", record);
            assert_eq!(read.filled_in().contains(Field::GptFlags), filled_in, "{}", record);
            let bytes = write_whole(&m).unwrap();
            assert_eq!(bytes, sequence(&[root, written, TRAILER]), "{}", record);
            let back = read_whole(&bytes).unwrap().objects.remove(0);
            assert_eq!(back.gpt().and_then(GptPartition::flags), Some(flags), "{}", record);
            assert!(back.eq_ignore_filled_in(read), "{}", record);
        }
    }

    /// retain_features() takes `readOnly`, `gptFlagNoAuto` and
    /// `gptFlagGrowFileSystem` away with their features. A `gptFlags` that
    /// a reader filled in keeps the flag of one that goes and is true, and
    /// is stated from then on. So a manifest that records `gpt-flags` alone
    /// has the flag, whether the record that was read stated `gptFlags` or
    /// not, and where the field was set after a reader filled `gptFlags` in
    /// as well. A field that is false and goes changes nothing, and a
    /// regular file made a directory has no `gptFlags` to keep.
    #[test]
    fn retains_the_flags_of_fields_that_go() {
        /// Sets the field of a flag of an object.
        type Set = fn(&mut FileObject);
        let only = r#"{"features":["gpt-flags"],"mediaType":"application/vnd.uapi.16.manifest"}"#;
        // An object as a writer of a manifest that records gpt-flags alone
        // writes it.
        let alone = |object: &FileObject| {
            let mut root = unordered_root();
            root.set_features(Features::GPT_FLAGS);
            let whole = Whole {
                root,
                objects: vec![object.clone()],
                signatures: Vec::new(),
            };
            write_whole(&whole).unwrap()
        };
        let cases: [(&str, &str, u64, Set); 3] = [
            (
                r#"{"features":["gpt-flags","read-only"],"mediaType":"application/vnd.uapi.16.manifest"}"#,
                "readOnly",
                GptPartition::FLAG_READ_ONLY,
                |o| o.inode_mut().set_read_only(Some(true)),
            ),
            (
                r#"{"features":["gpt-flag-no-auto","gpt-flags"],"mediaType":"application/vnd.uapi.16.manifest"}"#,
                "gptFlagNoAuto",
                GptPartition::FLAG_NO_AUTO,
                |o| o.gpt_mut().unwrap().set_flag_no_auto(Some(true)),
            ),
            (
                concat!(
                    r#"{"features":["gpt-flag-grow-file-system","gpt-flags"],"#,
                    r#""mediaType":"application/vnd.uapi.16.manifest"}"#
                ),
                "gptFlagGrowFileSystem",
                GptPartition::FLAG_GROW_FILE_SYSTEM,
                |o| o.gpt_mut().unwrap().set_flag_grow_file_system(Some(true)),
            ),
        ];
        for (root, field, flag, set_field) in cases {
            let kept = sequence(&[only, &format!(r#"{{"gptFlags":{},"name":"x"}}"#, flag), TRAILER]);
            // Read where the record states gptFlags, and where a copy by
            // this writer left them out, which the next reader fills in.
            let stated = format!(r#"{{"{}":true,"gptFlags":{},"name":"x"}}"#, field, flag);
            let first = read_whole(&sequence(&[root, &stated, TRAILER])).unwrap();
            let second = read_whole(&write_whole(&first).unwrap()).unwrap();
            assert!(second.objects[0].filled_in().contains(Field::GptFlags), "{}", field);
            for read in [&first.objects[0], &second.objects[0]] {
                let mut object = read.clone();
                object.retain_features(Features::GPT_FLAGS);
                assert_eq!(object.gpt().and_then(GptPartition::flags), Some(flag), "{}", field);
                assert!(!object.filled_in().contains(Field::GptFlags), "{}", field);
                assert_eq!(object.stated_features(), Features::GPT_FLAGS, "{}", field);
                let bytes = alone(&object);
                assert_eq!(bytes, kept, "{}", field);
                assert!(
                    read_whole(&bytes).unwrap().objects[0].eq_ignore_filled_in(&object),
                    "{}",
                    field
                );
            }
            // The field set after a reader filled in gptFlags of 0. With
            // every feature kept, gptFlags takes its flag and stays filled
            // in. Without the feature of the field, gptFlags keeps it.
            let plain = read_whole(&sequence(&[root, r#"{"name":"x"}"#, TRAILER]))
                .unwrap()
                .objects
                .remove(0);
            let mut set = plain.clone();
            set_field(&mut set);
            assert_eq!(set.gpt().and_then(GptPartition::flags), Some(0), "{}", field);
            let mut all = set.clone();
            all.retain_features(Features::ALL);
            assert_eq!(all.gpt().and_then(GptPartition::flags), Some(flag), "{}", field);
            assert!(all.filled_in().contains(Field::GptFlags), "{}", field);
            set.retain_features(Features::GPT_FLAGS);
            assert_eq!(alone(&set), kept, "{}", field);
            let mut cleared = plain.clone();
            cleared.retain_features(Features::GPT_FLAGS);
            assert!(cleared.filled_in().contains(Field::GptFlags), "{}", field);
            assert_eq!(
                alone(&cleared),
                sequence(&[only, r#"{"name":"x"}"#, TRAILER]),
                "{}",
                field
            );
            let mut directory = second.objects[0].clone();
            directory.set_inode_type(InodeType::Directory);
            directory.retain_features(Features::GPT_FLAGS);
            assert!(directory.filled_in().contains(Field::GptFlags), "{}", field);
            let bytes = alone(&directory);
            assert_eq!(
                bytes,
                sequence(&[only, r#"{"name":"x","type":"dir"}"#, TRAILER]),
                "{}",
                field
            );
        }
    }

    /// Checks that the keys of every object in `value` are in the order of
    /// their bytes.
    fn sorted(value: &serde_json::Value) {
        match value {
            serde_json::Value::Object(object) => {
                let keys: Vec<&str> = object.keys().map(String::as_str).collect();
                assert!(
                    keys.windows(2).all(|pair| pair[0].as_bytes() < pair[1].as_bytes()),
                    "{:?}",
                    keys
                );
                object.iter().for_each(|(_, value)| sorted(value));
            }
            serde_json::Value::Array(items) => items.iter().for_each(sorted),
            _ => {}
        }
    }

    /// `complete` goes out where it is not `yes`, as the first field of the
    /// root, since it sorts before every other, and reads back as what it
    /// was.
    #[test]
    fn complete_goes_out_unless_it_is_yes() {
        for (complete, field) in [
            (Complete::Yes, ""),
            (Complete::NoDir, r#""complete":"no-dir","#),
            (Complete::No, r#""complete":"no","#),
        ] {
            let mut root = RootObject::default();
            root.set_complete(complete);
            let records = written(&root, |_| {});
            let expected = format!(
                r#"{{{}"mediaType":"application/vnd.uapi.16.manifest","order":"codepoint"}}"#,
                field
            );
            assert_eq!(records[0], expected);
            let text: Vec<&str> = records.iter().map(String::as_str).collect();
            assert_eq!(read_whole(&sequence(&text)).unwrap().root.complete(), complete);
        }
    }

    #[test]
    fn keys_are_sorted_and_nothing_is_lost() {
        let object = everything();
        let mut device = FileObject::new(name("dev/null"));
        device.set_inode_type(InodeType::CharDevice);
        device.set_major(Some(1));
        device.set_minor(Some(3));
        let (mut root, _) = recording_all();
        root.order = Some(Order::Codepoint);
        root.complete = Complete::No;
        root.gpt_disk_uuid = Some(Uuid::new([0xab; Uuid::SIZE]));
        root.file_system = FileSystemIdentity {
            uuid: Some(Uuid::new([0xcd; Uuid::SIZE])),
            label: Some("ESP".into()),
            fat_serial: Some(FatSerial(0x1234_abcd)),
            ..FileSystemIdentity::default()
        };
        root.inode.set_mtime_nsec(Some(0));
        let mut signature = SignatureObject::new("pkcs7");
        signature.key = Some(vec![0xde, 0xad]);
        signature.data = Some(vec![1, 2, 3, 4]);
        let objects = [directory("a"), object.clone(), directory("dev"), device.clone()];
        let records = written(&root, |writer| {
            for object in &objects {
                writer.write_file(object).unwrap();
            }
            writer.write_signature(&signature).unwrap();
            writer.write_signature(&SignatureObject::new("openpgp")).unwrap();
        });
        // No whitespace but the one in the name and in a header, and every
        // key in its place.
        for record in &records {
            assert!(
                !record
                    .replace("a/\u{e9} \\\"quoted", "")
                    .replace("Bearer x", "")
                    .contains(char::is_whitespace),
                "{}",
                record
            );
            sorted(&json(record).unwrap());
        }
        let whole = json(&records[2]).unwrap();
        let keys: Vec<&str> = whole.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            [
                "contents",
                "extendedAttributes",
                "flagAppendOnly",
                "flagHidden",
                "flagImmutable",
                "flagSystem",
                "gid",
                "gptFlagGrowFileSystem",
                "gptFlagNoAuto",
                "gptFlags",
                "gptLabel",
                "gptTypeUuid",
                "gptUuid",
                "groupName",
                "inodeToken",
                "mTimeNSec",
                "mode",
                "name",
                "readOnly",
                "sha256",
                "size",
                "uid",
                "userName",
                "validSinceUSec",
                "validUntilUSec",
                "validity",
            ]
        );
        // A flag that is set goes out as true. One that is cleared needs
        // no field in a manifest that records it.
        assert_eq!(whole.get("flagHidden"), Some(&serde_json::Value::Bool(true)));
        let contents = whole.get("contents").unwrap().as_array().unwrap();
        let keys: Vec<&str> = contents[0].as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            [
                "encodedSha256",
                "encodedSize",
                "encoding",
                "file",
                "offset",
                "originalSha256",
                "originalSize"
            ]
        );
        assert_eq!(
            contents[1].to_string(),
            r#"{"httpHeaders":{"Authorization":"Bearer x","X-Foo":"bar"},"url":"https://example.com/blob"}"#
        );
        assert_eq!(contents[2].to_string(), r#"{"literal":"aGVsbG8="}"#);
        assert_eq!(contents[3].to_string(), "{}");
        let (_, recording) = recording_all();
        let listed = recording
            .split_once(r#","mediaType""#)
            .unwrap()
            .0
            .trim_start_matches('{');
        assert_eq!(
            records[0],
            format!(
                concat!(
                    r#"{{"complete":"no","fatSerial":"1234-ABCD",{},"fsLabel":"ESP","#,
                    r#""fsUUID":"cdcdcdcd-cdcd-cdcd-cdcd-cdcdcdcdcdcd","#,
                    r#""gptDiskUuid":"abababab-abab-abab-abab-abababababab","mTimeNSec":0,"#,
                    r#""mediaType":"application/vnd.uapi.16.manifest","order":"codepoint"}}"#
                ),
                listed
            )
        );
        assert_eq!(records[4], r#"{"major":1,"minor":3,"name":"dev/null","type":"chr"}"#);
        assert_eq!(
            records[5],
            r#"{"data":"AQIDBA==","key":"dead","mechanism":"pkcs7","mediaType":"application/vnd.uapi.16.signature"}"#
        );
        assert_eq!(
            records[6],
            r#"{"mechanism":"openpgp","mediaType":"application/vnd.uapi.16.signature"}"#
        );
        // A value that is a string of a manifest goes out as text, any
        // other as Base64: a NUL or a noncharacter makes it binary.
        assert!(records[2].contains(concat!(
            r#""extendedAttributes":{"user":{"binary":{"base64":"/wA="},"empty":{"text":""},"#,
            r#""noncharacter":{"base64":"Ye+/vg=="},"nul":{"base64":"YQBi"},"text":{"text":"value"}}}"#
        )));
        // What was written reads back as what was there, with what the
        // features of the manifest say about the fields that are not.
        let text: Vec<&str> = records.iter().map(String::as_str).collect();
        let m = read_whole(&sequence(&text)).unwrap();
        let mut expected_root = root.clone();
        expected_root.fill_in(Features::ALL);
        assert_eq!(m.root, expected_root);
        let mut expected: Vec<FileObject> = objects.to_vec();
        // The reader fills in what follows from a literal: how long it is.
        // The header fields went out in the order of their names.
        let literal = &mut expected[1].contents_mut()[2];
        (literal.encoded_size, literal.original_size) = (Some(5), Some(5));
        literal.filled_in.insert(Field::EncodedSize);
        literal.filled_in.insert(Field::OriginalSize);
        let headers = &mut expected[1].contents_mut()[1].http_headers;
        let mut sorted = headers.to_vec();
        sorted.sort();
        *headers = sorted.into();
        for object in &mut expected {
            // A flag that is cleared goes out as no field at all, and the
            // reader fills it in.
            let mut dos_flags = object.dos_flags();
            dos_flags.stated = dos_flags.set;
            object.set_dos_flags(dos_flags);
            let mut flags = object.inode().flags();
            flags.stated = flags.set;
            object.inode_mut().set_flags(flags);
            object.fill_in(Features::ALL);
        }
        assert_eq!(m.objects, expected);
        assert_eq!(m.signatures, [signature, SignatureObject::new("openpgp")]);
        assert_eq!(read_whole(&write_whole(&m).unwrap()).unwrap(), m);
    }

    #[test]
    fn the_order_of_the_objects() {
        let kind = |e: Error| match e.kind() {
            ErrorKind::Manifest(problem) => (problem, e.record_number(), e.field()),
            other => panic!("{:?}", other),
        };
        // An object has no flag its inode type does not have: the reader
        // says the same.
        let mut link = FileObject::new(name("l"));
        link.set_inode_type(InodeType::Symlink);
        link.inode_mut().set_flag_no_dump(Some(false));
        let mut writer = begun(Vec::new(), &RootObject::default()).unwrap();
        let e = writer.write_file(&link).unwrap_err();
        assert_eq!(
            e.to_string(),
            "manifest record 1 (l): 'flagNoDump' is not permitted on a lnk"
        );
        assert_eq!(
            kind(e),
            (ManifestProblem::FieldNotPermitted, Some(1), Some(Field::FlagNoDump))
        );
        // Every other file object has a name, and comes before the
        // signatures.
        let mut writer = begun(Vec::new(), &RootObject::default()).unwrap();
        let e = writer.write_file(&FileObject::new(NameBuf::default())).unwrap_err();
        assert_eq!(kind(e), (ManifestProblem::NoName, Some(1), Some(Field::Name)));
        writer.write_file(&FileObject::new(name("a"))).unwrap();
        writer.write_signature(&SignatureObject::new("pkcs7")).unwrap();
        let e = writer.write_file(&FileObject::new(name("b"))).unwrap_err();
        assert_eq!(kind(e), (ManifestProblem::FileAfterSignature, Some(3), None));
        // As for a reader, that comes before a missing name.
        let e = writer.write_file(&FileObject::new(NameBuf::default())).unwrap_err();
        assert_eq!(kind(e), (ManifestProblem::FileAfterSignature, Some(3), None));
        writer.write_signature(&SignatureObject::new("openpgp")).unwrap();
        let bytes = writer.finish().unwrap();
        let m = read_whole(&bytes).unwrap();
        assert_eq!((m.objects.len(), m.signatures.len()), (1, 2));
        // An object comes right after the object of its directory and in
        // the order the manifest declares, which a new root file object
        // declares as the code point order. One that does not is not
        // written, and the next one is checked against the one before it.
        let mut writer = begun(Vec::new(), &RootObject::default()).unwrap();
        writer.write_file(&FileObject::new(name("b"))).unwrap();
        let e = writer.write_file(&FileObject::new(name("a"))).unwrap_err();
        assert_eq!(kind(e), (ManifestProblem::OutOfOrder, Some(2), None));
        let e = writer.write_file(&FileObject::new(name("c/d"))).unwrap_err();
        assert_eq!(kind(e), (ManifestProblem::Misplaced, Some(2), None));
        writer.write_file(&directory("c")).unwrap();
        writer.write_file(&FileObject::new(name("c/d"))).unwrap();
        let m = read_whole(&writer.finish().unwrap()).unwrap();
        let names: Vec<&str> = m.objects.iter().map(|object| object.name().as_str()).collect();
        assert_eq!(names, ["b", "c", "c/d"]);
        // A name that comes again later is refused with the order, and
        // written without one, where the objects come as they are given.
        let mut writer = begun(Vec::new(), &RootObject::default()).unwrap();
        writer.write_file(&FileObject::new(name("b"))).unwrap();
        writer.write_file(&directory("c")).unwrap();
        let e = writer.write_file(&FileObject::new(name("b"))).unwrap_err();
        assert_eq!(kind(e), (ManifestProblem::OutOfOrder, Some(3), None));
        let mut writer = begun(Vec::new(), &unordered_root()).unwrap();
        for written in ["b", "a", "b"] {
            writer.write_file(&FileObject::new(name(written))).unwrap();
        }
        let m = read_whole(&writer.finish().unwrap()).unwrap();
        let names: Vec<&str> = m.objects.iter().map(|object| object.name().as_str()).collect();
        assert_eq!((m.root.order(), names), (None, vec!["b", "a", "b"]));
        // What a writer leaves that did not finish is no manifest.
        let mut unfinished = Vec::new();
        let mut writer = begun(&mut unfinished, &RootObject::default()).unwrap();
        writer.write_file(&FileObject::new(name("a"))).unwrap();
        drop(writer);
        let e = read_whole(&unfinished).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Manifest(ManifestProblem::NoTrailer));
    }

    /// A writer takes the objects of a manifest that is not complete where
    /// a reader takes them, below directories it leaves out, and refuses
    /// what a reader refuses, for the same problem.
    #[test]
    fn objects_of_incomplete_manifests() {
        let kind = |e: Error| match e.kind() {
            ErrorKind::Manifest(problem) => (problem, e.record_number(), e.field()),
            other => panic!("{:?}", other),
        };
        let file = |written: &str| FileObject::new(name(written));
        for complete in [Complete::NoDir, Complete::No] {
            let mut root = RootObject::default();
            root.set_complete(complete);
            let mut writer = begun(Vec::new(), &root).unwrap();
            writer.write_file(&file("a/b/x")).unwrap();
            writer.write_file(&file("a/c")).unwrap();
            // Below a file, and after objects below it.
            let e = writer.write_file(&file("a/c/d")).unwrap_err();
            assert_eq!(kind(e), (ManifestProblem::Misplaced, Some(3), None));
            let e = writer.write_file(&file("a")).unwrap_err();
            assert_eq!(kind(e), (ManifestProblem::Misplaced, Some(3), None));
            // A directory, where the manifest lists none.
            let refused = writer.write_file(&directory("e")).err().map(kind);
            let expected = (ManifestProblem::DirectoryNotPermitted, Some(3), Some(Field::Type));
            assert_eq!(refused, (complete == Complete::NoDir).then_some(expected));
            writer.write_file(&file("e/f")).unwrap();
            let bytes = writer.finish().unwrap();
            let m = read_whole(&bytes).unwrap();
            let names: Vec<&str> = m.objects.iter().map(|object| object.name().as_str()).collect();
            let expected: &[&str] = match complete {
                Complete::NoDir => &["a/b/x", "a/c", "e/f"],
                _ => &["a/b/x", "a/c", "e", "e/f"],
            };
            assert_eq!((m.root.complete(), names.as_slice()), (complete, expected));
        }
        // A complete manifest has the directory of every object.
        let mut writer = begun(Vec::new(), &RootObject::default()).unwrap();
        let e = writer.write_file(&file("a/b/x")).unwrap_err();
        assert_eq!(kind(e), (ManifestProblem::Misplaced, Some(1), None));
    }

    /// What is wrong with the root file object is wrong with record 0, as
    /// a reader has it. A root file object has neither a name nor another
    /// type than a directory, so neither can be wrong.
    #[test]
    fn errors_of_the_root_file_object() {
        let refused = |root: &RootObject| {
            let e = begun(Vec::new(), root).unwrap_err();
            let ErrorKind::Manifest(problem) = e.kind() else {
                panic!("{}", e);
            };
            (problem, e.record_number(), e.field(), e.to_string())
        };
        let mut root = RootObject::default();
        root.inode.set_uid(Some(u32::MAX));
        assert_eq!(
            refused(&root),
            (
                ManifestProblem::FieldOutOfRange,
                Some(0),
                Some(Field::Uid),
                "manifest record 0: uid 4294967295 is out of range".to_string()
            )
        );
        // The largest time, which C takes for none.
        let mut root = RootObject {
            features: Features::DEFAULT | Features::MTIME,
            ..RootObject::default()
        };
        root.inode.set_mtime_nsec(Some(u64::MAX));
        assert_eq!(
            refused(&root),
            (
                ManifestProblem::FieldOutOfRange,
                Some(0),
                Some(Field::MtimeNsec),
                "manifest record 0: mTimeNSec 18446744073709551615 is out of range".to_string()
            )
        );
        let mut root = RootObject::default();
        root.validity_window.set_valid_until_usec(Some(u64::MAX));
        assert_eq!(
            refused(&root),
            (
                ManifestProblem::FieldOutOfRange,
                Some(0),
                Some(Field::ValidUntilUsec),
                "manifest record 0: validUntilUSec 18446744073709551615 is out of range".to_string()
            )
        );
        // The fields of the features the specification has had the
        // longest and of those it has had the shortest.
        let mut root = RootObject::default();
        root.inode.set_mtime_nsec(Some(1));
        assert_eq!(refused(&root).0, ManifestProblem::UnlistedFeature);
        let mut root = RootObject::default();
        root.file_system.fat_serial = Some(FatSerial(0x1234_abcd));
        assert_eq!(
            refused(&root),
            (
                ManifestProblem::UnlistedFeature,
                Some(0),
                Some(Field::FatSerial),
                concat!(
                    "manifest record 0: 'fatSerial' is a field of the feature 'fat-serial', ",
                    "which the manifest does not record"
                )
                .to_string()
            )
        );
        // readOnly against mode.
        let mut root = RootObject {
            features: Features::DEFAULT | Features::READ_ONLY,
            ..RootObject::default()
        };
        root.inode.set_read_only(Some(true));
        root.inode.set_mode(Some(Mode::new(0o755).unwrap()));
        assert_eq!(
            refused(&root),
            (
                ManifestProblem::Contradiction,
                Some(0),
                Some(Field::ReadOnly),
                "manifest record 0: 'readOnly' and 'mode' contradict each other".to_string()
            )
        );
    }

    /// What a reader returned goes out as it came in, also where the
    /// reader filled in a field of a feature the manifest does not record.
    #[test]
    fn writes_what_it_read() {
        let hello = format!(r#""originalSha256":"{}""#, HELLO);
        for (features, record) in [
            // The size 0 follows from the hash of no data, and the other way
            // around.
            ("sha256", format!(r#"{{"name":"x","sha256":"{}"}}"#, EMPTY)),
            ("size", r#"{"name":"x","size":0}"#.to_string()),
            // The size of a symbolic link is the length of its target, and
            // so are the sizes of its contents object.
            (
                "symlink",
                r#"{"contents":[{"literal":"YS50eHQ="}],"name":"l","type":"lnk"}"#.to_string(),
            ),
            // The size of a part follows from the size of the data, and the
            // encoded data is the data without an encoding.
            (
                "",
                r#"{"contents":[{"file":"a","offset":2,"originalSize":7}],"name":"x"}"#.to_string(),
            ),
            (
                "",
                r#"{"contents":[{"encodedSize":5,"file":"a"}],"name":"x"}"#.to_string(),
            ),
            // The hash of all of the data is the hash of the object.
            (
                "size",
                format!(
                    r#"{{"contents":[{{"file":"a",{},"originalSize":5}}],"name":"x","size":5}}"#,
                    hello
                ),
            ),
            // What a manifest says without the fields of the features it
            // records.
            (
                r#"flag-hidden","flag-immutable","read-only","user-xattr"#,
                r#"{"name":"x"}"#.to_string(),
            ),
            // The largest size, time and device numbers there are, one below
            // what C takes for none.
            (
                r#"mtime","size"#,
                r#"{"mTimeNSec":18446744073709551614,"name":"x","size":18446744073709551614}"#.to_string(),
            ),
            (
                "device",
                r#"{"major":18446744073709551614,"minor":18446744073709551614,"name":"x","type":"blk"}"#.to_string(),
            ),
            (
                "",
                concat!(
                    r#"{"contents":[{"encodedSize":18446744073709551614,"encoding":"gzip","file":"a","#,
                    r#""originalSize":18446744073709551614}],"name":"x"}"#
                )
                .to_string(),
            ),
            ("", r#"{"name":"x","validUntilUSec":18446744073709551614}"#.to_string()),
        ] {
            let root = format!(
                r#"{{"features":[{}],"mediaType":"application/vnd.uapi.16.manifest"}}"#,
                Some(features)
                    .filter(|name| !name.is_empty())
                    .map(|name| format!("\"{}\"", name))
                    .unwrap_or_default()
            );
            let bytes = sequence(&[&root, &record, TRAILER]);
            let m = read_whole(&bytes).unwrap();
            assert_eq!(
                String::from_utf8(write_whole(&m).unwrap()).unwrap(),
                String::from_utf8(bytes).unwrap()
            );
        }
        // The root file object too.
        let root = concat!(
            r#"{"features":["flag-immutable","mode","read-only","user-xattr"],"#,
            r#""mediaType":"application/vnd.uapi.16.manifest","mode":365}"#
        );
        let bytes = sequence(&[root, TRAILER]);
        let m = read_whole(&bytes).unwrap();
        assert_eq!(m.root.inode.read_only(), Some(false));
        assert_eq!(write_whole(&m).unwrap(), bytes);
        for root in [
            r#"{"features":["mtime"],"mTimeNSec":18446744073709551614,"mediaType":"application/vnd.uapi.16.manifest"}"#,
            r#"{"mediaType":"application/vnd.uapi.16.manifest","validUntilUSec":18446744073709551614}"#,
        ] {
            let bytes = sequence(&[root, TRAILER]);
            assert_eq!(write_whole(&read_whole(&bytes).unwrap()).unwrap(), bytes);
        }
    }

    /// A root file object that lists exactly the default features says
    /// what one that lists none says. The writer leaves the list out, and
    /// a reader reads back the root it read.
    #[test]
    fn writes_back_a_list_of_the_default_features() {
        let names: Vec<String> = Features::DEFAULT.names().map(|name| format!("\"{}\"", name)).collect();
        let listed = format!(
            r#"{{"features":[{}],"mediaType":"application/vnd.uapi.16.manifest"}}"#,
            names.join(",")
        );
        let m = read_whole(&sequence(&[&listed, TRAILER])).unwrap();
        assert_eq!(m.root.features(), Features::DEFAULT);
        assert_eq!(m.root, read_whole(&manifest(&[])).unwrap().root);
        let written = write_whole(&m).unwrap();
        assert_eq!(written, manifest(&[]));
        assert_eq!(read_whole(&written).unwrap(), m);
    }

    /// A readOnly a reader filled in is left out like every field a reader
    /// fills in, also next to a mode that nobody may write. One the
    /// manifest gives would contradict that mode, for the reader and for
    /// the writer.
    #[test]
    fn writes_back_a_read_only_a_reader_filled_in() {
        let root = r#"{"features":["mode","read-only"],"mediaType":"application/vnd.uapi.16.manifest","mode":365}"#;
        let bytes = sequence(&[root, r#"{"mode":292,"name":"x"}"#, TRAILER]);
        let m = read_whole(&bytes).unwrap();
        for inode in [&m.root.inode, m.objects[0].inode()] {
            assert_eq!(inode.read_only(), Some(false));
            assert!(inode.own_filled_in().contains(Field::ReadOnly));
        }
        assert_eq!(write_whole(&m).unwrap(), bytes);
        // Given, it is refused.
        let contradiction = |e: Error| (e.kind(), e.field(), e.record_number(), e.to_string());
        let given = sequence(&[root, r#"{"mode":292,"name":"x","readOnly":false}"#, TRAILER]);
        let expected = (
            ErrorKind::Manifest(ManifestProblem::Contradiction),
            Some(Field::ReadOnly),
            Some(1),
            "manifest record 1 (x): 'readOnly' and 'mode' contradict each other".to_string(),
        );
        assert_eq!(contradiction(read_whole(&given).unwrap_err()), expected);
        let mut object = m.objects[0].clone();
        let read_only = object.inode().read_only();
        object.inode_mut().set_read_only(read_only);
        let mut writer = begun(Vec::new(), &m.root).unwrap();
        assert_eq!(contradiction(writer.write_file(&object).unwrap_err()), expected);
        // The root file object too.
        let given = concat!(
            r#"{"features":["mode","read-only"],"mediaType":"application/vnd.uapi.16.manifest","mode":365,"#,
            r#""readOnly":false}"#
        );
        let expected = (
            ErrorKind::Manifest(ManifestProblem::Contradiction),
            Some(Field::ReadOnly),
            Some(0),
            "manifest record 0: 'readOnly' and 'mode' contradict each other".to_string(),
        );
        assert_eq!(
            contradiction(read_whole(&sequence(&[given, TRAILER])).unwrap_err()),
            expected
        );
        let mut root = m.root.clone();
        let read_only = root.inode.read_only();
        root.inode.set_read_only(read_only);
        assert_eq!(contradiction(begun(Vec::new(), &root).unwrap_err()), expected);
    }

    /// A reader fills in what the features of partitions and `fs-label`
    /// say: a regular file without fields of its flags has them cleared,
    /// and the file system of the root has the empty label. They state no
    /// feature, the writer leaves them out, and a manifest is written back
    /// to the same bytes. A value a caller sets is stated.
    #[test]
    fn writes_back_partitions_and_labels_a_reader_filled_in() {
        let root = concat!(
            r#"{"features":["fs-label","gpt-flag-grow-file-system","gpt-flag-no-auto","gpt-flags"],"#,
            r#""mediaType":"application/vnd.uapi.16.manifest"}"#
        );
        let bytes = sequence(&[root, r#"{"name":"d","type":"dir"}"#, r#"{"name":"d/x"}"#, TRAILER]);
        let m = read_whole(&bytes).unwrap();
        // The root has the empty label, and a regular file a partition with
        // its flags cleared. A directory has no partition.
        assert_eq!(m.root.file_system().label(), Some(""));
        assert!(m.root.filled_in().contains(Field::FsLabel));
        let (directory, file) = (&m.objects[0], &m.objects[1]);
        assert!(directory.gpt().is_none());
        let gpt = file.gpt().unwrap();
        assert_eq!(
            (gpt.flags(), gpt.flag_no_auto(), gpt.flag_grow_file_system()),
            (Some(0), Some(false), Some(false))
        );
        for field in [Field::GptFlags, Field::GptFlagNoAuto, Field::GptFlagGrowFileSystem] {
            assert!(file.filled_in().contains(field), "{:?}", field);
        }
        assert_eq!(
            (m.root.stated_features(), file.stated_features()),
            (Features::NONE, Features::NONE)
        );
        assert_eq!(write_whole(&m).unwrap(), bytes);
        // Set by a caller, a value is stated, and is no longer the one a
        // reader filled in.
        let mut set = file.clone();
        set.gpt_mut().unwrap().set_flag_no_auto(Some(false));
        assert!(!set.filled_in().contains(Field::GptFlagNoAuto));
        assert_eq!(set.stated_features(), Features::GPT_FLAG_NO_AUTO);
        assert!(set.eq_ignore_filled_in(file) && set != *file);
        let (set_gpt, gpt) = (set.gpt().unwrap(), file.gpt().unwrap());
        assert!(set_gpt.eq_ignore_filled_in(gpt) && set_gpt != gpt);
        let mut root = m.root.clone();
        root.file_system_mut().set_label(Some(String::new()));
        assert_eq!(root.stated_features(), Features::FS_LABEL);
        assert!(root.eq_ignore_filled_in(&m.root) && root != m.root);
        let (set_identity, identity) = (root.file_system(), m.root.file_system());
        assert!(set_identity.eq_ignore_filled_in(identity) && set_identity != identity);

        // What a reader filled in is not in the record of the object, and
        // a writer holds it neither against the type of the object nor
        // against the features of the manifest it writes: a regular file
        // made a directory, and a read-only file in a manifest that records
        // no flags of partitions.
        let root = concat!(
            r#"{"features":["gpt-flags","read-only"],"#,
            r#""mediaType":"application/vnd.uapi.16.manifest"}"#
        );
        let m = read_whole(&sequence(&[root, r#"{"name":"a"}"#, TRAILER])).unwrap();
        let mut directory = m.objects[0].clone();
        directory.set_inode_type(InodeType::Directory);
        begun(Vec::new(), &m.root).unwrap().write_file(&directory).unwrap();
        let mut read_only = m.objects[0].clone();
        read_only.inode_mut().set_read_only(Some(true));
        let mut other = m.root.clone();
        other.set_features(Features::READ_ONLY);
        begun(Vec::new(), &other).unwrap().write_file(&read_only).unwrap();
        // Where the manifest records gptFlags, gptFlags that are not there
        // have only those flags set whose fields are true, which a
        // read-only file does not contradict. The gptFlags of 0 that the
        // reader filled in stay, and are left out, and the next reader
        // fills in the read-only flag.
        assert_eq!(read_only.gpt().and_then(GptPartition::flags), Some(0));
        let whole = Whole {
            root: m.root.clone(),
            objects: vec![read_only],
            signatures: Vec::new(),
        };
        let bytes = write_whole(&whole).unwrap();
        assert_eq!(bytes, sequence(&[root, r#"{"name":"a","readOnly":true}"#, TRAILER]));
        let read = read_whole(&bytes).unwrap().objects.remove(0);
        assert_eq!(
            read.gpt().and_then(GptPartition::flags),
            Some(GptPartition::FLAG_READ_ONLY)
        );
        assert!(read.filled_in().contains(Field::GptFlags));
    }

    /// The flags and the extended attributes a reader filled in are, like
    /// a readOnly it filled in, no fields the object has: they state no
    /// feature, the writer leaves them out, and its checks hold them
    /// neither against the features of the manifest nor against the type
    /// of the object. A flag a caller sets is stated, cleared or not.
    #[test]
    fn writes_back_flags_and_attributes_a_reader_filled_in() {
        let root = concat!(
            r#"{"features":["flag-hidden","flag-no-dump","read-only","user-xattr"],"#,
            r#""mediaType":"application/vnd.uapi.16.manifest"}"#
        );
        let bytes = sequence(&[root, r#"{"name":"x"}"#, TRAILER]);
        let m = read_whole(&bytes).unwrap();
        let object = &m.objects[0];
        assert_eq!(object.flag_hidden(), Some(false));
        assert_eq!(object.inode().flag_no_dump(), Some(false));
        assert_eq!(object.inode().user_xattrs().map(|xattrs| xattrs.len()), Some(0));
        for filled_in in [object.filled_in(), m.root.inode().filled_in()] {
            for field in [Field::ExtendedAttributes, Field::FlagNoDump, Field::ReadOnly] {
                assert!(filled_in.contains(field), "{:?}", field);
            }
        }
        assert!(object.filled_in().contains(Field::FlagHidden));
        assert_eq!(
            (m.root.stated_features(), object.stated_features()),
            (Features::NONE, Features::NONE)
        );
        assert_eq!(write_whole(&m).unwrap(), bytes);
        // Under a manifest that records none of the features, on a fifo,
        // and for the root file object.
        let mut writer = begun(Vec::new(), &RootObject::default()).unwrap();
        writer.write_file(object).unwrap();
        let mut fifo = object.clone();
        fifo.set_inode_type(InodeType::Fifo);
        let mut writer = begun(Vec::new(), &m.root).unwrap();
        writer.write_file(&fifo).unwrap();
        let mut root = m.root.clone();
        root.set_features(Features::DEFAULT);
        begun(Vec::new(), &root).unwrap();
        // Set by a caller, the cleared flag is stated and needs its
        // feature, so the manifest says it is cleared.
        let mut set = object.clone();
        set.set_flag_hidden(Some(false));
        assert!(!set.filled_in().contains(Field::FlagHidden));
        assert_eq!(set.stated_features(), Features::FLAG_HIDDEN);
        let mut writer = begun(Vec::new(), &RootObject::default()).unwrap();
        let e = writer.write_file(&set).unwrap_err();
        assert_eq!(
            (e.kind(), e.field()),
            (
                ErrorKind::Manifest(ManifestProblem::UnlistedFeature),
                Some(Field::FlagHidden)
            )
        );
        let mut writer = begun(Vec::new(), &m.root).unwrap();
        writer.write_file(&set).unwrap();
    }

    /// The writer leaves out what the specification recommends to leave
    /// out where it says nothing more, and a reader fills it in again.
    #[test]
    fn leaves_out_what_the_specification_recommends() {
        let empty: Sha256 = EMPTY.parse().unwrap();
        // The hash of no data next to the size 0.
        let mut object = FileObject::new(name("x"));
        object.set_size(Some(0));
        object.set_sha256(Some(empty));
        // With an encoding, that of the encoded and of the original data.
        let mut encoded = ContentsObject::new(ContentsLocation::File(path("x.gz")));
        encoded.encoding = Some("gzip".into());
        (encoded.encoded_size, encoded.encoded_sha256) = (Some(0), Some(empty));
        (encoded.original_size, encoded.original_sha256) = (Some(0), Some(empty));
        // Without an encoding, the encoded size and hash next to the
        // original ones, which say the same.
        let mut plain = ContentsObject::new(ContentsLocation::File(path("x")));
        (plain.encoded_size, plain.encoded_sha256) = (Some(0), Some(empty));
        (plain.original_size, plain.original_sha256) = (Some(0), Some(empty));
        object.put_contents(vec![encoded, plain]);
        let written = record(&object);
        assert_eq!(
            written,
            concat!(
                r#"{"contents":[{"encodedSize":0,"encoding":"gzip","file":"x.gz","originalSize":0},"#,
                r#"{"file":"x","originalSize":0}],"name":"x","size":0}"#
            )
        );
        let (_, root) = recording_all();
        let m = read_whole(&sequence(&[&root, &written, TRAILER])).unwrap();
        let read = &m.objects[0];
        assert_eq!((read.size(), read.sha256()), (Some(0), Some(empty)));
        for contents in read.contents() {
            let data = (contents.encoded_size, contents.encoded_sha256);
            assert_eq!(data, (Some(0), Some(empty)));
            let data = (contents.original_size, contents.original_sha256);
            assert_eq!(data, (Some(0), Some(empty)));
        }
        // Where only the encoded size says it, it stays.
        let mut only = FileObject::new(name("y"));
        only.put_contents(vec![ContentsObject {
            encoded_size: Some(5),
            ..ContentsObject::new(ContentsLocation::File(path("y")))
        }]);
        assert_eq!(
            record(&only),
            r#"{"contents":[{"encodedSize":5,"file":"y"}],"name":"y"}"#
        );
    }

    /// What a reader read in another form than the one the writer writes
    /// can grow on the way back. A record close to MAX_RECORD_SIZE grows
    /// past it then, and the writer refuses it.
    #[test]
    fn a_record_that_grows_past_the_limit() {
        let root = r#"{"features":["gpt-uuid","user-xattr"],"mediaType":"application/vnd.uapi.16.manifest"}"#;
        // A UUID without its hyphens, which the writer writes with them.
        let uuid = "11".repeat(Uuid::SIZE);
        let record = |pad: usize| {
            format!(
                r#"{{"extendedAttributes":{{"user":{{"p":{{"text":"{}"}}}}}},"gptUuid":"{}","name":"a"}}"#,
                "p".repeat(pad),
                uuid
            )
        };
        let frame = sequence(&[&record(0)]).len();
        let largest = record(MAX_RECORD_SIZE - frame);
        assert_eq!(sequence(&[&largest]).len(), MAX_RECORD_SIZE);
        let m = read_whole(&sequence(&[root, &largest, TRAILER])).unwrap();
        let e = write_whole(&m).unwrap_err();
        assert_eq!(
            (e.kind(), e.record_number(), e.name()),
            (ErrorKind::TooLarge, Some(1), Some("a"))
        );
    }

    /// A record stops where it would be larger than MAX_RECORD_SIZE, so an
    /// object far larger than that is refused before all of it is written:
    /// here a value of control characters, which take six bytes each as
    /// text.
    #[test]
    fn stops_where_the_record_is_too_large() {
        let mut object = FileObject::new(name("a"));
        object.inode_mut().add_user_xattr("p", vec![1; MAX_RECORD_SIZE]);
        let mut record = Vec::new();
        let e = Encoder::put_together(&mut record, &object, None).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::TooLarge);
        assert!(record.len() < MAX_RECORD_SIZE, "{}", record.len());
        assert!(record.starts_with(b"\x1e{\"extendedAttributes\":{\"user\":{\"p\":{\"text\":\"\\u0001"));
    }

    /// Strings go out with delete and the control characters of C1, U+0080
    /// to U+009F, escaped, besides those of C0, which JSON escapes, in every
    /// kind of string that can have them: a name and the name of a user, of
    /// a group and of an extended attribute, which can have those of C1, the
    /// text of an extended attribute, a URL, the value of an HTTP header and
    /// a mechanism, which can have any but NUL, and an extension value,
    /// whose text goes out as it is otherwise. A label can have none. So
    /// nothing of the manifest is a control character to a terminal but the
    /// record separators and the newlines, and a reader takes back what was
    /// written.
    #[test]
    fn escapes_control_characters() {
        // What sets the title of a terminal and clears it, with ESC and BEL
        // of C0, and with OSC, ST and CSI of C1. The space without a break
        // and the e with an acute come after C1, and are no controls.
        let (c0, c1, after) = (
            "\u{1b}]0;x\u{7}\u{1b}[2J\u{7f}",
            "\u{9d}0;x\u{9c}\u{9b}2J\u{80}\u{9f}",
            "\u{a0}\u{e9}",
        );
        let all = format!("{}{}{}", c0, c1, after);
        let root = RootObject {
            features: Features::from_names(["group-name", "user-name", "user-xattr"]).unwrap(),
            ..RootObject::default()
        };
        let mut object = FileObject::new(name(&format!("a{}{}", c1, after)));
        object
            .inode_mut()
            .add_user_xattr(format!("b{}{}", c1, after), all.as_bytes());
        object.inode_mut().set_user_name(Some(format!("u{}{}", c1, after)));
        object.inode_mut().set_group_name(Some(format!("g{}{}", c1, after)));
        let mut url = ContentsObject::new(ContentsLocation::Url(format!("https://x/{}", all)));
        url.add_http_header("X-A".into(), all.clone());
        object.set_contents(vec![url]);
        let text = serde_json::to_string(&all).unwrap();
        // serde_json escapes those of C0 alone.
        assert!(text.contains(c1));
        object.set_extensions(extensions(&[("xA", text.as_str())]));
        let signature = SignatureObject::new(all.as_str());
        let whole = Whole {
            root,
            objects: vec![object],
            signatures: vec![signature],
        };
        let bytes = write_whole(&whole).unwrap();
        let written = String::from_utf8(bytes.clone()).unwrap();
        let raw: Vec<char> = written
            .chars()
            .filter(|&c| c.is_control() && c != '\x1e' && c != '\n')
            .collect();
        assert!(raw.is_empty(), "{:?}", written);
        let (escaped_c0, escaped_c1) = (
            r"\u001b]0;x\u0007\u001b[2J\u007f",
            r"\u009d0;x\u009c\u009b2J\u0080\u009f",
        );
        // The name, the names of the user and the group, the name and the
        // text of the extended attribute, the URL, the value of the header,
        // the extension value and the mechanism.
        assert_eq!(written.matches(escaped_c1).count(), 9, "{}", written);
        assert_eq!(written.matches(escaped_c0).count(), 5, "{}", written);
        assert_eq!(written.matches(after).count(), 9, "{}", written);
        let read = read_whole(&bytes).unwrap();
        assert_eq!(read.objects[0].name(), whole.objects[0].name());
        fn xattrs(object: &FileObject) -> Option<Vec<(&str, &[u8])>> {
            object.inode().user_xattrs().map(Iterator::collect)
        }
        assert_eq!(xattrs(&read.objects[0]), xattrs(&whole.objects[0]));
        let (inode, given) = (read.objects[0].inode(), whole.objects[0].inode());
        assert_eq!(
            (inode.user_name(), inode.group_name()),
            (given.user_name(), given.group_name())
        );
        let (contents, given) = (&read.objects[0].contents()[0], &whole.objects[0].contents()[0]);
        assert_eq!(
            (contents.url(), &contents.http_headers),
            (given.url(), &given.http_headers)
        );
        assert_eq!(
            read.objects[0].extension_value("xA"),
            whole.objects[0].extension_value("xA")
        );
        assert_eq!(read.signatures, whole.signatures);
    }

    /// An object with two faults is refused for the one a reader finds
    /// first in its record, by a reader and by the writer. The one fault
    /// they do not share is an encoding that is not in lower case, which a
    /// reader lowers the case of and the writer refuses.
    #[test]
    fn the_first_of_two_faults() {
        /// Gives an object fields.
        type Give = fn(&mut FileObject);
        /// A character that no string of a manifest may hold.
        fn noncharacter() -> char {
            char::from_u32(0xfdd0).unwrap()
        }
        let root = RootObject {
            features: Features::DEFAULT | Features::READ_ONLY | Features::USER_NAME | Features::FS_LABEL,
            ..RootObject::default()
        };
        let root_text = concat!(
            r#"{"features":["device","fs-label","gid","hardlink","mode","read-only","sha256","size","symlink","#,
            r#""uid","user-name"],"mediaType":"application/vnd.uapi.16.manifest"}"#
        );
        let cases: Vec<(String, Give, ErrorKind)> = vec![
            // A record too large, before a string the JSON parser refuses.
            (
                format!(
                    r#"{{"contents":[{{"literal":"{}"}}],"name":"x","userName":"u{}"}}"#,
                    "AAAA".repeat(MAX_RECORD_SIZE / 4),
                    noncharacter()
                ),
                |o| {
                    let literal = ContentsLocation::Literal(vec![0; MAX_RECORD_SIZE / 4 * 3]);
                    o.put_contents(vec![ContentsObject::new(literal)]);
                    o.inode_mut().set_user_name(Some(format!("u{}", noncharacter())));
                },
                ErrorKind::TooLarge,
            ),
            // A string the JSON parser refuses, before any value.
            (
                "{\"name\":\"x\",\"uid\":65535,\"userName\":\"u\u{fdd0}\"}".into(),
                |o| {
                    o.inode_mut().set_uid(Some(65535));
                    o.inode_mut().set_user_name(Some("u\u{fdd0}".into()));
                },
                ErrorKind::Manifest(ManifestProblem::InvalidString),
            ),
            // A key the JSON parser finds twice in an object, header fields
            // of the same name, before any value.
            (
                r#"{"contents":[{"httpHeaders":{"A":"b","A":"c"},"url":"https://example.com/x"}],"name":"x","uid":65535}"#
                    .into(),
                |o| {
                    o.put_contents(vec![ContentsObject {
                        http_headers: vec![("A".into(), "b".into()), ("A".into(), "c".into())].into(),
                        ..ContentsObject::new(ContentsLocation::Url("https://example.com/x".into()))
                    }]);
                    o.inode_mut().set_uid(Some(65535));
                },
                ErrorKind::Manifest(ManifestProblem::DuplicateKey),
            ),
            // Too many contents objects, before what is wrong with one of
            // them.
            (
                format!(
                    r#"{{"contents":[{{"literal":"YQ==","originalSize":5}}{}],"name":"x"}}"#,
                    r#",{"literal":"YQ=="}"#.repeat(MAX_CONTENTS)
                ),
                |o| {
                    o.put_contents((0..=MAX_CONTENTS)
                        .map(|_| ContentsObject::new(ContentsLocation::Literal(b"a".to_vec())))
                        .collect());
                    o.contents_mut()[0].original_size = Some(5);
                },
                ErrorKind::Manifest(ManifestProblem::InvalidContents),
            ),
            // The fields of a contents object against each other, before
            // the value of a field behind it.
            (
                r#"{"contents":[{"file":"a","httpHeaders":{"A":"b"}}],"name":"x","uid":65535}"#.into(),
                |o| {
                    o.put_contents(vec![ContentsObject {
                        http_headers: vec![("A".into(), "b".into())].into(),
                        ..ContentsObject::new(ContentsLocation::File(path("a")))
                    }]);
                    o.inode_mut().set_uid(Some(65535));
                },
                ErrorKind::Manifest(ManifestProblem::InvalidContents),
            ),
            // A literal against its hash, before the value of a field
            // behind it.
            (
                format!(
                    r#"{{"contents":[{{"literal":"aGVsbG8=","originalSha256":"{}"}}],"name":"x","uid":65535}}"#,
                    WORLD
                ),
                |o| {
                    o.put_contents(vec![ContentsObject {
                        original_sha256: WORLD.parse().ok(),
                        ..ContentsObject::new(ContentsLocation::Literal(b"hello".to_vec()))
                    }]);
                    o.inode_mut().set_uid(Some(65535));
                },
                ErrorKind::Manifest(ManifestProblem::Contradiction),
            ),
            // A value, before a missing name.
            (
                r#"{"uid":65535}"#.into(),
                |o| {
                    o.set_name(NameBuf::default());
                    o.inode_mut().set_uid(Some(65535));
                },
                ErrorKind::Manifest(ManifestProblem::FieldOutOfRange),
            ),
            // A value, before a field the inode type does not permit.
            (
                r#"{"name":"x","size":1,"type":"fifo","uid":65535}"#.into(),
                |o| {
                    o.set_inode_type(InodeType::Fifo);
                    o.set_size(Some(1));
                    o.inode_mut().set_uid(Some(65535));
                },
                ErrorKind::Manifest(ManifestProblem::FieldOutOfRange),
            ),
            // A field the inode type does not permit, before fields that
            // contradict each other.
            (
                r#"{"mode":420,"name":"x","readOnly":true,"size":1,"type":"fifo"}"#.into(),
                |o| {
                    o.set_inode_type(InodeType::Fifo);
                    o.set_size(Some(1));
                    o.inode_mut().set_mode(Some(Mode::new(0o644).unwrap()));
                    o.inode_mut().set_read_only(Some(true));
                },
                ErrorKind::Manifest(ManifestProblem::FieldNotPermitted),
            ),
            // Fields that contradict each other, before a field of a
            // feature the manifest does not record.
            (
                r#"{"mTimeNSec":1,"mode":420,"name":"x","readOnly":true}"#.into(),
                |o| {
                    o.inode_mut().set_mtime_nsec(Some(1));
                    o.inode_mut().set_mode(Some(Mode::new(0o644).unwrap()));
                    o.inode_mut().set_read_only(Some(true));
                },
                ErrorKind::Manifest(ManifestProblem::Contradiction),
            ),
            // A value, before a field of a feature the manifest does not
            // record.
            (
                r#"{"mTimeNSec":1,"name":"x","uid":65535}"#.into(),
                |o| {
                    o.inode_mut().set_mtime_nsec(Some(1));
                    o.inode_mut().set_uid(Some(65535));
                },
                ErrorKind::Manifest(ManifestProblem::FieldOutOfRange),
            ),
        ];
        for (record, give, kind) in cases {
            let label: String = record.chars().take(100).collect();
            let e = read_whole(&sequence(&[root_text, &record, TRAILER])).unwrap_err();
            assert_eq!((e.kind(), e.record_number()), (kind, Some(1)), "{}", label);
            let mut object = FileObject::new(name("x"));
            give(&mut object);
            let mut writer = begun(Vec::new(), &root).unwrap();
            let w = writer.write_file(&object).unwrap_err();
            assert_eq!(
                (w.kind(), w.record_number()),
                (e.kind(), e.record_number()),
                "{}",
                label
            );
        }
        // A string the JSON parser refuses, before a file object after a
        // signature object.
        let record = format!(r#"{{"name":"x","userName":"u{}"}}"#, noncharacter());
        let e = read_whole(&sequence(&[root_text, SIGNATURE, &record, TRAILER])).unwrap_err();
        assert_eq!(
            (e.kind(), e.record_number()),
            (ErrorKind::Manifest(ManifestProblem::InvalidString), Some(2))
        );
        let mut writer = begun(Vec::new(), &root).unwrap();
        writer.write_signature(&SignatureObject::new("pkcs7")).unwrap();
        let mut object = FileObject::new(name("x"));
        object.inode_mut().set_user_name(Some(format!("u{}", noncharacter())));
        let w = writer.write_file(&object).unwrap_err();
        assert_eq!((w.kind(), w.record_number()), (e.kind(), e.record_number()));
        // A file object after a signature object, before a missing name.
        let e = read_whole(&sequence(&[root_text, SIGNATURE, r#"{"uid":65535}"#, TRAILER])).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Manifest(ManifestProblem::FileAfterSignature));
        let mut writer = begun(Vec::new(), &root).unwrap();
        writer.write_signature(&SignatureObject::new("pkcs7")).unwrap();
        let mut nameless = FileObject::new(NameBuf::default());
        nameless.inode_mut().set_uid(Some(65535));
        let w = writer.write_file(&nameless).unwrap_err();
        assert_eq!((w.kind(), w.record_number()), (e.kind(), e.record_number()));
        // The root file object: the label of the file system comes before
        // the user ID.
        let given = concat!(
            r#"{"features":["fs-label"],"fsLabel":"a\tb","mediaType":"application/vnd.uapi.16.manifest","#,
            r#""uid":65535}"#
        );
        let e = read_whole(&sequence(&[given, TRAILER])).unwrap_err();
        assert_eq!(
            (e.kind(), e.field()),
            (
                ErrorKind::Manifest(ManifestProblem::WrongFieldType),
                Some(Field::FsLabel)
            )
        );
        let mut root = RootObject {
            features: Features::FS_LABEL,
            ..RootObject::default()
        };
        root.file_system.label = Some("a\tb".into());
        root.inode.set_uid(Some(65535));
        let w = begun(Vec::new(), &root).unwrap_err();
        assert_eq!(
            (w.kind(), w.field(), w.record_number()),
            (e.kind(), e.field(), e.record_number())
        );
    }

    /// What the writer writes has values the reader takes: a string has
    /// no NUL and no noncharacter, and the value of a field keeps to its
    /// rules.
    #[test]
    fn checks_what_it_writes() {
        /// Gives an object a value.
        type Give = fn(&mut FileObject);
        /// Contents at a URL, with the header fields `headers`.
        fn headers(headers: &[(&str, &str)]) -> ContentsObject {
            ContentsObject {
                http_headers: headers
                    .iter()
                    .map(|&(name, value)| (name.into(), value.into()))
                    .collect::<Vec<_>>()
                    .into(),
                ..ContentsObject::new(ContentsLocation::Url("https://example.com/x".into()))
            }
        }
        /// Contents in the encoding `encoding`.
        fn encoded(encoding: &str) -> ContentsObject {
            ContentsObject {
                encoding: Some(encoding.into()),
                ..ContentsObject::new(ContentsLocation::File(path("x.gz")))
            }
        }
        /// Gives `object` the extended attribute `name`, without a value.
        fn xattr(object: &mut FileObject, name: &str) {
            object
                .inode_mut()
                .set_user_xattrs(Some(BTreeMap::from([(name.to_string(), Vec::new())])));
        }
        /// The partition label `label`.
        fn gpt(label: &str) -> Option<GptPartition> {
            Some(GptPartition {
                label: Some(label.into()),
                ..GptPartition::default()
            })
        }
        let cases: [(Give, ManifestProblem, Field); 28] = [
            // The largest integer, which C takes for none of a size, a time
            // or a device number. Without an encoding the encoded size does
            // not go out next to the original one, so a reader finds the
            // original one.
            (
                |o| o.set_size(Some(u64::MAX)),
                ManifestProblem::FieldOutOfRange,
                Field::Size,
            ),
            (
                |o| o.inode_mut().set_mtime_nsec(Some(u64::MAX)),
                ManifestProblem::FieldOutOfRange,
                Field::MtimeNsec,
            ),
            (
                |o| o.set_major(Some(u64::MAX)),
                ManifestProblem::FieldOutOfRange,
                Field::Major,
            ),
            (
                |o| o.set_minor(Some(u64::MAX)),
                ManifestProblem::FieldOutOfRange,
                Field::Minor,
            ),
            (
                |o| {
                    o.put_contents(vec![ContentsObject {
                        encoded_size: Some(u64::MAX),
                        ..encoded("gzip")
                    }])
                },
                ManifestProblem::FieldOutOfRange,
                Field::EncodedSize,
            ),
            (
                |o| {
                    o.put_contents(vec![ContentsObject {
                        original_size: Some(u64::MAX),
                        ..encoded("gzip")
                    }])
                },
                ManifestProblem::FieldOutOfRange,
                Field::OriginalSize,
            ),
            (
                |o| {
                    o.put_contents(vec![ContentsObject {
                        encoded_size: Some(u64::MAX),
                        original_size: Some(u64::MAX),
                        ..ContentsObject::new(ContentsLocation::File(path("x")))
                    }])
                },
                ManifestProblem::FieldOutOfRange,
                Field::OriginalSize,
            ),
            (
                |o| o.validity_window_mut().set_valid_until_usec(Some(u64::MAX)),
                ManifestProblem::FieldOutOfRange,
                Field::ValidUntilUsec,
            ),
            (
                |o| o.inode_mut().set_uid(Some(u32::MAX)),
                ManifestProblem::FieldOutOfRange,
                Field::Uid,
            ),
            (
                |o| o.inode_mut().set_gid(Some(u32::MAX)),
                ManifestProblem::FieldOutOfRange,
                Field::Gid,
            ),
            // -1 as a 16-bit ID is no ID either.
            (
                |o| o.inode_mut().set_uid(Some(65535)),
                ManifestProblem::FieldOutOfRange,
                Field::Uid,
            ),
            (
                |o| o.inode_mut().set_gid(Some(65535)),
                ManifestProblem::FieldOutOfRange,
                Field::Gid,
            ),
            (
                |o| o.inode_mut().set_user_name(Some("u\u{fdd0}".into())),
                ManifestProblem::InvalidString,
                Field::UserName,
            ),
            (
                |o| o.inode_mut().set_user_name(Some("u\0".into())),
                ManifestProblem::InvalidString,
                Field::UserName,
            ),
            (
                |o| o.inode_mut().set_group_name(Some("a:b".into())),
                ManifestProblem::WrongFieldType,
                Field::GroupName,
            ),
            (
                |o| xattr(o, "a\0b"),
                ManifestProblem::InvalidString,
                Field::ExtendedAttributes,
            ),
            (
                |o| xattr(o, ""),
                ManifestProblem::InvalidExtendedAttributes,
                Field::ExtendedAttributes,
            ),
            (
                |o| o.set_gpt(gpt("x\0")),
                ManifestProblem::InvalidString,
                Field::GptLabel,
            ),
            (
                |o| o.set_gpt(gpt("a\tb")),
                ManifestProblem::WrongFieldType,
                Field::GptLabel,
            ),
            // A URL that is no absolute URI and an encoding without a name,
            // which a reader refuses. A URL of any scheme and the encoding
            // that stands for none it takes, as a reader does.
            (
                |o| o.put_contents(vec![ContentsObject::new(ContentsLocation::Url("example.com/x".into()))]),
                ManifestProblem::InvalidContents,
                Field::Url,
            ),
            (
                |o| o.put_contents(vec![encoded("")]),
                ManifestProblem::InvalidContents,
                Field::Encoding,
            ),
            (
                |o| o.put_contents(vec![encoded("Identity")]),
                ManifestProblem::InvalidContents,
                Field::Encoding,
            ),
            // A reader lowers the case of an encoding, a manifest has it in
            // lower case.
            (
                |o| o.put_contents(vec![encoded("GZIP")]),
                ManifestProblem::InvalidContents,
                Field::Encoding,
            ),
            (
                |o| o.put_contents(vec![encoded("gzip\u{ffff}")]),
                ManifestProblem::InvalidString,
                Field::Encoding,
            ),
            (
                |o| o.put_contents(vec![headers(&[("bad name", "b")])]),
                ManifestProblem::InvalidContents,
                Field::HttpHeaders,
            ),
            (
                |o| o.put_contents(vec![headers(&[("A", "b"), ("a", "c")])]),
                ManifestProblem::InvalidContents,
                Field::HttpHeaders,
            ),
            (
                |o| o.put_contents(vec![headers(&[("A", "b\nc")])]),
                ManifestProblem::InvalidContents,
                Field::HttpHeaders,
            ),
            (
                |o| o.put_contents(vec![ContentsObject::default(); MAX_CONTENTS + 1]),
                ManifestProblem::InvalidContents,
                Field::Contents,
            ),
        ];
        let (root, _) = recording_all();
        for (give, problem, field) in cases {
            let mut object = FileObject::new(name("x"));
            give(&mut object);
            let mut writer = begun(Vec::new(), &root).unwrap();
            let e = writer.write_file(&object).unwrap_err();
            assert_eq!(
                (e.kind(), e.field(), e.record_number(), e.name()),
                (ErrorKind::Manifest(problem), Some(field), Some(1), Some("x")),
                "{:?}",
                object
            );
        }
        // A contents object can't refer to the root, which no path names. A
        // reader refuses a record that has one that does.
        let (_, root_text) = recording_all();
        let record = r#"{"contents":[{"file":""}],"name":"x"}"#;
        let e = read_whole(&sequence(&[&root_text, record, TRAILER])).unwrap_err();
        assert_eq!(
            (e.kind(), e.field(), e.to_string()),
            (
                ErrorKind::Manifest(ManifestProblem::InvalidContents),
                Some(Field::File),
                "manifest record 1 (x): contents file reference: name is empty: ''".to_string()
            )
        );
        // A field of a feature the manifest does not record, also one of
        // those the specification added last.
        let mut object = FileObject::new(name("x"));
        object.inode_mut().set_read_only(Some(true));
        let mut writer = begun(Vec::new(), &RootObject::default()).unwrap();
        let e = writer.write_file(&object).unwrap_err();
        assert_eq!(
            (e.kind(), e.field()),
            (
                ErrorKind::Manifest(ManifestProblem::UnlistedFeature),
                Some(Field::ReadOnly)
            )
        );
        // The label of the file system, which only the root has.
        for (label, problem) in [
            ("a\u{ffff}", ManifestProblem::InvalidString),
            ("a\0b", ManifestProblem::InvalidString),
            ("a\u{1}b", ManifestProblem::WrongFieldType),
        ] {
            let mut root = RootObject {
                features: Features::DEFAULT | Features::FS_LABEL,
                ..RootObject::default()
            };
            root.file_system.label = Some(label.into());
            let e = begun(Vec::new(), &root).unwrap_err();
            assert_eq!(
                (e.kind(), e.field(), e.record_number()),
                (ErrorKind::Manifest(problem), Some(Field::FsLabel), Some(0)),
                "{:?}",
                label
            );
        }
        // The mechanism of a signature.
        let mut writer = begun(Vec::new(), &RootObject::default()).unwrap();
        let e = writer
            .write_signature(&SignatureObject::new("pkcs7\u{fffe}"))
            .unwrap_err();
        assert_eq!(
            (e.kind(), e.field(), e.record_number()),
            (
                ErrorKind::Manifest(ManifestProblem::InvalidString),
                Some(Field::Mechanism),
                Some(1)
            )
        );
        // What the reader takes, the writer takes.
        let mut object = FileObject::new(name("x"));
        object.inode_mut().set_uid(Some(65534));
        object.inode_mut().set_gid(Some(u32::MAX - 1));
        object.inode_mut().set_user_name(Some("Domain Users".into()));
        object.put_contents(vec![headers(&[("A", "b"), ("B", "")]); MAX_CONTENTS]);
        let mut writer = begun(Vec::new(), &root).unwrap();
        writer.write_file(&object).unwrap();
        let m = read_whole(&writer.finish().unwrap()).unwrap();
        let read = &m.objects[0];
        assert_eq!(
            (read.inode().uid(), read.inode().user_name(), read.contents().len()),
            (Some(65534), Some("Domain Users"), MAX_CONTENTS)
        );
    }

    /// The writer refuses what a reader refuses of the fields of an object
    /// against its inode type and against each other.
    #[test]
    fn checks_the_fields_against_each_other() {
        /// Gives an object fields.
        type Give = fn(&mut FileObject);
        /// The fields of a partition with the attribute flags `flags`.
        fn partition(flags: u64) -> Option<GptPartition> {
            Some(GptPartition {
                flags: Some(flags),
                ..GptPartition::default()
            })
        }
        /// Contents in the file "x".
        fn file() -> ContentsObject {
            ContentsObject::new(ContentsLocation::File(path("x")))
        }
        /// The literal "hello".
        fn hello() -> ContentsObject {
            ContentsObject::new(ContentsLocation::Literal(b"hello".to_vec()))
        }
        let cases: [(Give, ManifestProblem, Option<Field>); 22] = [
            // Fields the inode type does not permit.
            (
                |o| {
                    o.set_inode_type(InodeType::Fifo);
                    o.set_size(Some(1));
                },
                ManifestProblem::FieldNotPermitted,
                Some(Field::Size),
            ),
            (
                |o| {
                    o.set_inode_type(InodeType::CharDevice);
                    o.put_contents(vec![file()]);
                },
                ManifestProblem::FieldNotPermitted,
                Some(Field::Contents),
            ),
            (
                |o| {
                    o.set_inode_type(InodeType::Socket);
                    o.set_sha256(EMPTY.parse().ok());
                },
                ManifestProblem::FieldNotPermitted,
                Some(Field::Contents),
            ),
            (
                |o| o.set_major(Some(1)),
                ManifestProblem::FieldNotPermitted,
                Some(Field::Major),
            ),
            (
                |o| {
                    o.set_inode_type(InodeType::Symlink);
                    o.inode_mut().set_mode(Some(Mode::new(0o777).unwrap()));
                },
                ManifestProblem::FieldNotPermitted,
                Some(Field::Mode),
            ),
            (
                |o| {
                    o.set_inode_type(InodeType::Directory);
                    o.set_inode_token(NonZeroU64::new(1));
                },
                ManifestProblem::FieldNotPermitted,
                Some(Field::InodeToken),
            ),
            (
                |o| {
                    o.set_inode_type(InodeType::Directory);
                    o.set_gpt(partition(0));
                },
                ManifestProblem::FieldNotPermitted,
                Some(Field::GptFlags),
            ),
            (
                |o| {
                    o.set_inode_type(InodeType::Symlink);
                    o.set_flag_hidden(Some(true));
                },
                ManifestProblem::FieldNotPermitted,
                Some(Field::FlagHidden),
            ),
            // readOnly against mode and against gptFlags, both ways, and
            // gptFlags against the field of one of its flags.
            (
                |o| {
                    o.inode_mut().set_read_only(Some(true));
                    o.inode_mut().set_mode(Some(Mode::new(0o644).unwrap()));
                },
                ManifestProblem::Contradiction,
                Some(Field::ReadOnly),
            ),
            (
                |o| {
                    o.inode_mut().set_read_only(Some(true));
                    o.set_gpt(partition(0));
                },
                ManifestProblem::Contradiction,
                Some(Field::GptFlags),
            ),
            (
                |o| {
                    o.inode_mut().set_read_only(Some(false));
                    o.set_gpt(partition(GptPartition::FLAG_READ_ONLY));
                },
                ManifestProblem::Contradiction,
                Some(Field::GptFlags),
            ),
            // The manifest records readOnly, so an object without it is not
            // read-only.
            (
                |o| o.set_gpt(partition(GptPartition::FLAG_READ_ONLY)),
                ManifestProblem::Contradiction,
                Some(Field::GptFlags),
            ),
            (
                |o| {
                    o.set_gpt(partition(GptPartition::FLAG_NO_AUTO));
                    o.gpt_mut().unwrap().flag_no_auto = Some(false);
                },
                ManifestProblem::Contradiction,
                Some(Field::GptFlags),
            ),
            // The size 0 against the hash, and the other way around.
            (
                |o| {
                    o.set_size(Some(0));
                    o.set_sha256(HELLO.parse().ok());
                },
                ManifestProblem::Contradiction,
                Some(Field::Size),
            ),
            (
                |o| {
                    o.set_size(Some(5));
                    o.set_sha256(EMPTY.parse().ok());
                },
                ManifestProblem::Contradiction,
                Some(Field::Sha256),
            ),
            // httpHeaders without a URL, and a part beyond the data.
            (
                |o| {
                    o.put_contents(vec![ContentsObject {
                        http_headers: vec![("A".into(), "b".into())].into(),
                        ..file()
                    }]);
                },
                ManifestProblem::InvalidContents,
                Some(Field::HttpHeaders),
            ),
            (
                |o| {
                    o.set_size(Some(5));
                    o.put_contents(vec![ContentsObject {
                        original_size: Some(6),
                        offset: 2,
                        ..file()
                    }]);
                },
                ManifestProblem::Contradiction,
                Some(Field::Offset),
            ),
            // A literal against the hashes of its contents object, without
            // and with an encoding, and against the hash of the object, all
            // of the data and a part of it.
            (
                |o| {
                    o.put_contents(vec![ContentsObject {
                        original_sha256: WORLD.parse().ok(),
                        ..hello()
                    }]);
                },
                ManifestProblem::Contradiction,
                Some(Field::Literal),
            ),
            (
                |o| {
                    o.put_contents(vec![ContentsObject {
                        encoded_sha256: WORLD.parse().ok(),
                        ..hello()
                    }]);
                },
                ManifestProblem::Contradiction,
                Some(Field::Literal),
            ),
            (
                |o| {
                    o.put_contents(vec![ContentsObject {
                        encoding: Some("gzip".into()),
                        encoded_sha256: WORLD.parse().ok(),
                        ..hello()
                    }]);
                },
                ManifestProblem::Contradiction,
                Some(Field::Literal),
            ),
            (
                |o| {
                    o.set_sha256(WORLD.parse().ok());
                    o.put_contents(vec![hello()]);
                },
                ManifestProblem::Contradiction,
                Some(Field::Literal),
            ),
            (
                |o| {
                    o.set_size(Some(2));
                    o.set_sha256(HELLO.parse().ok());
                    o.put_contents(vec![hello()]);
                },
                ManifestProblem::Contradiction,
                Some(Field::Literal),
            ),
        ];
        let (root, _) = recording_all();
        for (give, problem, field) in cases {
            let mut object = FileObject::new(name("x"));
            give(&mut object);
            let mut writer = begun(Vec::new(), &root).unwrap();
            let e = writer.write_file(&object).unwrap_err();
            assert_eq!(
                (e.kind(), e.field(), e.record_number(), e.name()),
                (ErrorKind::Manifest(problem), field, Some(1), Some("x")),
                "{:?}: {}",
                object,
                e
            );
            // Nothing of it was written.
            assert_eq!(writer.finish().unwrap(), sequence(&[&recording_all().1, TRAILER]));
        }
    }

    /// A literal is the data as it is stored, so the writer refuses what a
    /// reader refuses of it: a literal that does not match a hash of its
    /// contents object or the hash of the object. The literal "hello" with
    /// the hash of "world" was written and read back once, and only a copy
    /// of its data failed.
    #[test]
    fn checks_literals_against_their_hashes() {
        let world = Sha256::digest(b"world");
        let hello = || vec![ContentsObject::new(ContentsLocation::Literal(b"hello".to_vec()))];
        let mut contents_first = FileObject::new(name("x"));
        contents_first.set_contents(hello());
        contents_first.set_sha256(Some(world));
        let mut hash_first = FileObject::new(name("x"));
        hash_first.set_sha256(Some(world));
        hash_first.set_contents(hello());
        let facts = |e: Error| (e.kind(), e.field(), e.record_number(), e.to_string());
        let expected = (
            ErrorKind::Manifest(ManifestProblem::Contradiction),
            Some(Field::Literal),
            Some(1),
            "manifest record 1 (x): the data in literal contents does not match 'sha256'".to_string(),
        );
        for object in [&contents_first, &hash_first] {
            let mut writer = begun(Vec::new(), &RootObject::default()).unwrap();
            assert_eq!(facts(writer.write_file(object).unwrap_err()), expected, "{:?}", object);
        }
        let record = format!(
            r#"{{"contents":[{{"literal":"aGVsbG8="}}],"name":"x","sha256":"{}"}}"#,
            WORLD
        );
        assert_eq!(
            facts(read_whole(&sequence(&[ROOT, &record, TRAILER])).unwrap_err()),
            expected
        );
        // What agrees is read and written back: a literal with the hash of
        // its contents object, a part of one with the hash of the object,
        // one with the hash another contents object gives, and an encoded
        // one, whose hash of the decoded data is not checked.
        for record in [
            format!(
                r#"{{"contents":[{{"literal":"aGVsbG8=","originalSha256":"{}"}}],"name":"x"}}"#,
                HELLO
            ),
            format!(
                r#"{{"contents":[{{"literal":"aGVsbG8=","offset":1}}],"name":"x","sha256":"{}"}}"#,
                Sha256::digest(b"ello")
            ),
            format!(
                r#"{{"contents":[{{"literal":"aGVsbG8="}},{{"file":"a","originalSha256":"{}","originalSize":5}}],"name":"x"}}"#,
                HELLO
            ),
            format!(
                r#"{{"contents":[{{"encoding":"gzip","literal":"Z3o=","originalSha256":"{}"}}],"name":"x"}}"#,
                WORLD
            ),
        ] {
            let bytes = sequence(&[ROOT, &record, TRAILER]);
            let m = read_whole(&bytes).unwrap_or_else(|e| panic!("{}: {}", record, e));
            assert_eq!(write_whole(&m).unwrap(), bytes, "{}", record);
        }
    }

    /// An encoder appends what a writer writes, and nothing where it fails.
    #[test]
    fn encodes_what_a_writer_writes() {
        let (root, _) = recording_all();
        let whole = Whole {
            root: root.clone(),
            objects: vec![directory("a"), everything()],
            signatures: Vec::new(),
        };
        let mut text = String::new();
        let mut encoder = Encoder::begin(&root, &mut text).unwrap();
        for object in &whole.objects {
            encoder.append_file(object, &mut text).unwrap();
        }
        // A name that came before is refused once the record was put
        // together, and taken back.
        let appended = text.clone();
        let e = encoder.append_file(&directory("a"), &mut text).unwrap_err();
        assert_eq!(
            (e.kind(), e.record_number()),
            (ErrorKind::Manifest(ManifestProblem::DuplicateName), Some(3))
        );
        assert_eq!(text, appended);
        encoder.finish(&mut text).unwrap();
        assert_eq!(text.as_bytes(), write_whole(&whole).unwrap());
        // Nothing follows the trailer.
        let appended = text.len();
        for e in [
            encoder.append_file(&FileObject::new(name("z")), &mut text).unwrap_err(),
            encoder
                .append_file(&FileObject::new(NameBuf::default()), &mut text)
                .unwrap_err(),
            encoder.finish(&mut text).unwrap_err(),
        ] {
            assert_eq!(
                (e.kind(), e.record_number()),
                (ErrorKind::Manifest(ManifestProblem::DataAfterTrailer), Some(4))
            );
        }
        assert_eq!(text.len(), appended);
    }

    /// The extension fields `fields`, each a name and the text of a value.
    fn extensions(fields: &[(&str, &str)]) -> BTreeMap<ExtensionName, ExtensionValue> {
        let field =
            |&(name, text): &(&str, &str)| (ExtensionName::new(name).unwrap(), ExtensionValue::parse(text).unwrap());
        fields.iter().map(field).collect()
    }

    /// The extension fields of an object go out last, behind the fields of
    /// the specification, in the order of their names, and each value as
    /// its text is: the keys in the order its vendor gave them, the escapes,
    /// all the digits of a number and the fields that are null inside it,
    /// without the whitespace a setter drops. A reader takes back what was
    /// written, the signed part of the manifest among it.
    #[test]
    fn writes_extension_fields() {
        let given = [
            ("xB", r#"{"z":1,"a":{"n":null},"e":"\u00e9\/"}"#),
            ("xA", "1.0"),
            ("xAb", "[ null , 1e-400 ]"),
            ("xZ", "9007199254740993"),
        ];
        let behind =
            r#","xA":1.0,"xAb":[null,1e-400],"xB":{"z":1,"a":{"n":null},"e":"\u00e9\/"},"xZ":9007199254740993}"#;
        let mut object = everything();
        object.set_extensions(extensions(&given));
        object.contents_mut()[1].set_extensions(extensions(&given[..1]));
        let (mut root, _) = recording_all();
        root.set_extensions(extensions(&given[1..2]));
        let mut signature = SignatureObject::new("pkcs7");
        signature.set_extensions(extensions(&given[3..]));
        let whole = Whole {
            root,
            objects: vec![directory("a"), object],
            signatures: vec![signature],
        };
        let mut writer = begun_with_tee(Vec::new(), &whole.root, Vec::new()).unwrap();
        for object in &whole.objects {
            writer.write_file(object).unwrap();
        }
        writer.write_signature(&whole.signatures[0]).unwrap();
        let signed = writer.tee_mut().clone();
        let bytes = writer.finish().unwrap();
        let text = String::from_utf8(bytes.clone()).unwrap();
        let records: Vec<&str> = text
            .split('\x1e')
            .skip(1)
            .map(|record| record.trim_end_matches('\n'))
            .collect();
        assert!(
            records[0].ends_with(r#""mediaType":"application/vnd.uapi.16.manifest","xA":1.0}"#),
            "{}",
            records[0]
        );
        assert!(records[2].ends_with(behind), "{}", records[2]);
        assert!(
            records[2].contains(r#""url":"https://example.com/blob","xB":{"z":1,"#),
            "{}",
            records[2]
        );
        assert!(records[3].ends_with(r#""mediaType":"application/vnd.uapi.16.signature","xZ":9007199254740993}"#));
        // The keys of each object of the specification are sorted, those of
        // a value are its vendor's.
        for record in &records {
            let value = json(record).unwrap();
            let keys: Vec<&str> = value.as_object().unwrap().keys().map(String::as_str).collect();
            assert!(keys.windows(2).all(|pair| pair[0] < pair[1]), "{:?}", keys);
        }
        let mut reader = Reader::open_with_tee(&bytes[..], Vec::new());
        let mut read = Whole {
            root: reader
                .next()
                .and_then(|root| match root {
                    Ok(crate::Object::Root(root)) => Some(*root.into_value()),
                    _ => None,
                })
                .unwrap(),
            objects: Vec::new(),
            signatures: Vec::new(),
        };
        for object in &mut reader {
            match object.unwrap() {
                crate::Object::File(object) => read.objects.push(*object.into_value()),
                crate::Object::Signature(signature) => read.signatures.push(signature),
                crate::Object::Root(_) => unreachable!(),
            }
        }
        assert_eq!(reader.into_parts().1, signed);
        assert!(read.root.extensions().eq(whole.root.extensions()));
        assert_eq!(read.objects[1].extension_value("xB").unwrap().as_str(), given[0].1);
        assert_eq!(
            read.objects[1].contents()[1].extension_value("xB").unwrap().as_str(),
            given[0].1
        );
        assert_eq!(
            read.objects[1].extension_value("xAb").unwrap().as_str(),
            "[null,1e-400]"
        );
        assert_eq!(read.root.extension_value("xA").unwrap().as_str(), "1.0");
        assert_eq!(read.signatures, whole.signatures);
        assert_eq!(write_whole(&read).unwrap(), bytes);
    }

    /// Every name of a field of the specification sorts before every
    /// extension name, so a record has its extension fields last. The
    /// reader reads each field by its name, see record_decoder.rs, and so
    /// does this.
    #[test]
    fn fields_sort_before_extension_fields() {
        let (root, _) = recording_all();
        let mut object = everything();
        object.add_extension(ExtensionName::new("xA").unwrap(), ExtensionValue::parse("0").unwrap());
        let records = written(&root, |writer| {
            writer.write_file(&directory("a")).unwrap();
            writer.write_file(&object).unwrap();
        });
        let value = json(&records[2]).unwrap();
        let keys: Vec<&str> = value.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(keys.last(), Some(&"xA"));
        assert!(keys.iter().all(|key| *key <= "xA"), "{:?}", keys);
    }

    /// Extension fields count toward the size of their record, as every
    /// field does. A record they make larger than MAX_RECORD_SIZE is
    /// refused, whatever object it is of, and one that is as large as a
    /// record may be is written.
    #[test]
    fn extension_fields_count_toward_the_size() {
        let string = |length: usize| ExtensionValue::parse(&format!(r#""{}""#, "a".repeat(length))).unwrap();
        let named = |length: usize| BTreeMap::from([(ExtensionName::new("xA").unwrap(), string(length))]);
        let mut object = FileObject::new(name("a"));
        object.set_extensions(named(0));
        let frame = sequence(&[&record(&object)]).len();
        object.set_extensions(named(MAX_RECORD_SIZE - frame));
        assert_eq!(sequence(&[&record(&object)]).len(), MAX_RECORD_SIZE);
        object.set_extensions(named(MAX_RECORD_SIZE - frame + 1));
        let (root, _) = recording_all();
        let mut writer = begun(Vec::new(), &root).unwrap();
        let e = writer.write_file(&object).unwrap_err();
        assert_eq!((e.kind(), e.name()), (ErrorKind::TooLarge, Some("a")));
        // The largest value there is, a string of MAX_RECORD_SIZE bytes
        // with its quotes, makes any record too large.
        let largest = MAX_RECORD_SIZE - 2;
        let mut contents = ContentsObject::default();
        contents.set_extensions(named(largest));
        let mut object = FileObject::new(name("a"));
        object.add_contents_object(contents);
        let e = writer.write_file(&object).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::TooLarge);
        let mut signature = SignatureObject::new("pkcs7");
        signature.set_extensions(named(largest));
        let e = writer.write_signature(&signature).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::TooLarge);
        let mut large = root.clone();
        large.set_extensions(named(largest));
        let e = begun(Vec::new(), &large).unwrap_err();
        assert_eq!((e.kind(), e.name()), (ErrorKind::TooLarge, Some("")));
    }

    /// What quarry hands over comes back byte for byte: set, written and
    /// read.
    #[test]
    fn quarry_values() {
        let mut object = FileObject::new(name("a"));
        object.set_extensions(extensions(&[
            ("xAmutableQuarry", QUARRY[0]),
            ("xAmutableTufExt", QUARRY[1]),
        ]));
        let whole = Whole {
            root: unordered_root(),
            objects: vec![object],
            signatures: Vec::new(),
        };
        let bytes = write_whole(&whole).unwrap();
        let text = String::from_utf8(bytes.clone()).unwrap();
        let expected = format!(
            r#"{{"name":"a","xAmutableQuarry":{},"xAmutableTufExt":{}}}"#,
            QUARRY[0], QUARRY[1]
        );
        assert!(text.contains(&expected), "{}", text);
        let read = read_whole(&bytes).unwrap();
        assert!(read.objects[0].eq_ignore_filled_in(&whole.objects[0]));
        let texts: Vec<&str> = read.objects[0].extensions().map(|(_, value)| value.as_str()).collect();
        assert_eq!(texts, QUARRY);
        assert_eq!(write_whole(&read).unwrap(), bytes);
    }
}
