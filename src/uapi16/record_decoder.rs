// SPDX-License-Identifier: LGPL-2.1-or-later
//! Reading one record of a manifest into the object it holds, and the
//! rules for the fields of the objects, which the writer checks what it
//! writes against as well.
//!
//! A record is read once, member by member: serde_json reads it, and the
//! visitors here take its values as they come. Whether it is JSON at all
//! is only known at its end, and so is its media type, which says what
//! kind of object it is. So the first error in a field is kept and
//! reported once the record is known to hold a file object, or, for an
//! error of a key, a signature object. A key of the object of the record
//! that is not printable ASCII, or that only differs from `mediaType` by
//! case, fails the record whatever it holds. The rules are those of the
//! specification, and where it leaves something open those of systemd's
//! reader, src/shared/uapi16-manifest.c.
//!
//! The same goes for the extension fields of a file object, of the root, of
//! a contents object and of a signature object, see [`ExtensionName`]. The
//! value of each is held to the rules of a manifest where it comes, as any
//! value the reader passes over, and is taken once the media type says
//! that the object keeps it. That is where the depth of a value is checked,
//! which is less than serde_json reads, see [`ExtensionValue::parse`]. The
//! extension fields of a trailer and of an object of another media type
//! are passed over, as any other field the reader does not know.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::convert::Infallible;
use std::fmt;
use std::marker::PhantomData;
use std::num::NonZeroU64;

use serde_core::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::value::RawValue;

use crate::base64::Base64;
use crate::error::{Error, Field, ManifestProblem};
use crate::extension::{self, ExtensionName, ExtensionValue};
use crate::hex::Hex;
use crate::object::{
    ContentsLocation, ContentsObject, DosFlags, FatSerial, FileObject, FileSystemIdentity, FlagSet, GptPartition,
    InodeAttributes, InodeFlags, InodeType, Mode, RootObject, SignatureObject, Uuid, Validity,
};
use crate::strict::{self, FieldTable, Key, Members, ParseError, Skip, Strict};
use crate::wipe::WipedString;
use crate::{
    Complete, Features, FilePath, Name, NameBuf, Order, Sha256, MANIFEST_MEDIA_TYPE, MAX_CONTENTS,
    SIGNATURE_MEDIA_TYPE, TRAILER_MEDIA_TYPE, USER_NAMESPACE,
};

/// The user and group ID that is -1 as an unsigned 32-bit integer,
/// `(uid_t) -1`, which stands for no ID.
const INVALID_ID: u32 = u32::MAX;
/// The user and group ID that is -1 as an unsigned 16-bit integer, which
/// the legacy 16-bit system calls take for no ID.
const INVALID_ID_16: u32 = u16::MAX as u32;
/// The symbols the scheme of a URL may have after its first letter,
/// besides letters and digits, RFC 3986's scheme.
const URL_SCHEME_SYMBOLS: &[u8] = b"+-.";
/// The symbols an HTTP field name may have besides letters and digits,
/// RFC 9110's tchar.
const TOKEN_SYMBOLS: &[u8] = b"!#$%&'*+-.^_`|~";
/// What the value of an HTTP header field cannot have.
const LINE_BREAKS: [char; 2] = ['\r', '\n'];

/// What a record holds.
pub(crate) enum DecodedObject {
    /// A file object with the fields its record states that it holds as
    /// none, see [`Vacant`], or what is wrong with it.
    File(Result<(Box<FileObject>, Vacant), Error>),
    /// A signature object.
    Signature(SignatureObject),
    /// The trailer object.
    Trailer,
    /// An object of a media type this crate does not know.
    Other,
}

/// What the `mediaType` of a record says it is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum MediaType {
    /// None was given, or null: the record holds a file object.
    Absent,
    /// The one of a manifest, which the first object of a manifest has to
    /// have.
    Manifest,
    Signature,
    Trailer,
    Other,
}

/// A member that has to be a string, as it was found.
enum StringMember<'a> {
    /// Not there, or null.
    Absent,
    String(Cow<'a, str>),
    /// There, and not a string.
    NotString,
}

/// What is wrong with a hash and the size of the data it is the hash of:
/// data of size 0 has the hash of no data, and only it has.
enum SizeHashConflict {
    /// The hash of no data, with a size that is not 0.
    EmptyHashWithSize,
    /// The size 0, with a hash that is not the one of no data.
    ZeroSizeWithHash,
}

/// The object a message is about. An error about an object in a record
/// names the record and the name of the object, see the Display of
/// [`Error`], and its message says nothing more of them. That of an object
/// in no record yet names it in front: `file object (EFI/BOOT)`, `root
/// file object` and `signature object`. See [`Subject::says`].
#[derive(Clone, Copy)]
pub(crate) struct Subject<'a> {
    /// The number of the record the object is in, if it is in one.
    record_number: Option<u64>,
    /// What the object is, for a message about one in no record.
    what: &'static str,
    name: Option<&'a str>,
}

/// The size of some data and its hash, as far as they are known.
#[derive(Clone, Copy, Debug)]
#[cfg_attr(test, derive(Default, PartialEq, Eq))]
pub(crate) struct SizeAndHash {
    pub(crate) size: Option<u64>,
    pub(crate) sha256: Option<Sha256>,
}

/// What a contents object says of its data, as it is stored and as it is
/// once decoded, with what follows from its fields.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ContentsData {
    /// The data as it is stored, in its encoding.
    pub(crate) encoded: SizeAndHash,
    /// The data once it is decoded.
    pub(crate) original: SizeAndHash,
}

/// What a fill-in from the contents objects of a file object found of
/// them, which the next one goes on from, see
/// [`FileObject::fill_in_from_contents`]. A file object keeps it with its
/// contents objects, as long as nothing but adds changed them.
#[derive(Clone, Copy, Default)]
pub(crate) struct ContentsChecked {
    /// How many contents objects, from the first on, were checked, and
    /// filled in where a reader takes them.
    count: usize,
    /// Whether a reader refuses one of those.
    refused: bool,
    /// The size the object gave and the hash of its data, where the
    /// literals of those agree with the hash as parts of that size.
    literals: Option<(Option<u64>, Sha256)>,
}

impl<'a> Subject<'a> {
    /// The file object `object` of the record with the number
    /// `record_number`. For None, it is one that is in no manifest yet, or
    /// one of a record whose number is not known, as one of a writer behind
    /// a signed part that it did not write.
    pub(crate) fn new(object: &'a FileObject, record_number: impl Into<Option<u64>>) -> Subject<'a> {
        Subject {
            record_number: record_number.into(),
            what: "file object",
            name: (!object.name().is_root()).then_some(object.name().as_str()),
        }
    }

    /// A file object of the record with the number `record_number` that
    /// has no name, or whose name is not known yet.
    pub(crate) fn unnamed(record_number: u64) -> Subject<'static> {
        Subject {
            record_number: Some(record_number),
            what: "file object",
            name: None,
        }
    }

    /// The root file object, in the record with the number
    /// `record_number`, which is the first one, or in none yet for None.
    pub(crate) fn root(record_number: Option<u64>) -> Subject<'static> {
        Subject {
            record_number,
            what: "root file object",
            name: None,
        }
    }

    /// A signature object of the record with the number `record_number`,
    /// or of none where the number is not known.
    pub(crate) fn signature(record_number: Option<u64>) -> Subject<'static> {
        Subject {
            record_number,
            what: "signature object",
            name: None,
        }
    }

    /// The message of an error about the object that says `message`. Where
    /// the object is in a record, the error names the record and the
    /// object, and the message is `message` alone. Otherwise the message says
    /// in front which object it is about.
    pub(crate) fn says(self, message: impl fmt::Display) -> String {
        match self.record_number {
            Some(_) => message.to_string(),
            None => format!("{}: {}", self, message),
        }
    }

    /// The object as a message names it in front, where it does: where the
    /// object is in no record, see [`Subject::says`]. None where it is in
    /// one, which the error names.
    pub(crate) fn in_front(&self) -> Option<&dyn fmt::Display> {
        self.record_number.is_none().then_some(self as &dyn fmt::Display)
    }
}

impl fmt::Display for Subject<'_> {
    /// What the object is, and its name where it has one.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.what)?;
        match self.name {
            Some(name) => write!(f, " ({})", name.escape_debug()),
            None => Ok(()),
        }
    }
}

impl SizeAndHash {
    /// Reconciles the size and the hash: the size 0 gives the hash of no
    /// data and the hash of no data the size 0, and the two must not
    /// contradict each other.
    fn reconcile(&mut self) -> Result<(), SizeHashConflict> {
        match (self.sha256, self.size) {
            (Some(hash), Some(size)) if hash == Sha256::EMPTY && size != 0 => {
                return Err(SizeHashConflict::EmptyHashWithSize)
            }
            (Some(hash), Some(0)) if hash != Sha256::EMPTY => return Err(SizeHashConflict::ZeroSizeWithHash),
            (Some(hash), None) if hash == Sha256::EMPTY => self.size = Some(0),
            (None, Some(0)) => self.sha256 = Some(Sha256::EMPTY),
            _ => {}
        }
        Ok(())
    }
}

impl SizeHashConflict {
    /// The error about the object `subject` names, or about a contents
    /// object of it, whose hash is the field `hash` and whose size the field
    /// `size`.
    fn into_error(self, subject: Subject<'_>, hash: Field, size: Field) -> Error {
        match self {
            SizeHashConflict::EmptyHashWithSize => Error::manifest(
                ManifestProblem::Contradiction,
                subject.says(format_args!(
                    "'{}' is the hash of no data, but '{}' is not 0",
                    hash, size
                )),
            )
            .at(hash),
            SizeHashConflict::ZeroSizeWithHash => Error::manifest(
                ManifestProblem::Contradiction,
                subject.says(format_args!(
                    "'{}' is 0, but '{}' is not the hash of no data",
                    size, hash
                )),
            )
            .at(size),
        }
    }
}

impl FieldTable {
    /// The fields of a file object this crate reads, the most common
    /// first.
    const FILE_OBJECT: FieldTable = FieldTable::new(&[
        Field::Name,
        Field::Size,
        Field::Sha256,
        Field::MtimeNsec,
        Field::Mode,
        Field::Type,
        Field::Uid,
        Field::Gid,
        Field::Contents,
        Field::MediaType,
        Field::UserName,
        Field::GroupName,
        Field::Major,
        Field::Minor,
        Field::InodeToken,
        Field::ExtendedAttributes,
        Field::ReadOnly,
        Field::FlagHidden,
        Field::FlagSystem,
        Field::FlagArchive,
        Field::FlagAppendOnly,
        Field::FlagImmutable,
        Field::FlagNoAtime,
        Field::FlagNoCow,
        Field::FlagNoDump,
        Field::GptLabel,
        Field::GptUuid,
        Field::GptTypeUuid,
        Field::GptDiskUuid,
        Field::GptFlags,
        Field::GptFlagNoAuto,
        Field::GptFlagGrowFileSystem,
        Field::FatSerial,
        Field::FsUuid,
        Field::FsLabel,
        Field::Order,
        Field::Complete,
        Field::Features,
        Field::ValidSinceUsec,
        Field::ValidUntilUsec,
        Field::Validity,
    ]);
    /// The fields of a contents object.
    const CONTENTS_OBJECT: FieldTable = FieldTable::new(&[
        Field::File,
        Field::Url,
        Field::Literal,
        Field::Encoding,
        Field::EncodedSize,
        Field::EncodedSha256,
        Field::OriginalSize,
        Field::OriginalSha256,
        Field::Offset,
        Field::HttpHeaders,
    ]);
    /// The fields of the value of an extended attribute.
    const XATTR_VALUE: FieldTable = FieldTable::new(&[Field::Text, Field::Base64]);
    /// The fields of a signature object.
    const SIGNATURE_OBJECT: FieldTable = FieldTable::new(&[Field::Mechanism, Field::Key, Field::Data]);
}

/// An object as far as its record was read: what does not go into a
/// [`FileObject`] as it is. The fields only the root file object has are
/// kept apart, so that the first record makes a [`RootObject`] of the
/// draft and every other record a [`FileObject`].
struct Draft {
    object: Box<FileObject>,
    name: Option<NameBuf>,
    /// The name as the record has it, when it is not a valid one.
    invalid_name: Option<String>,
    inode_type: Option<InodeType>,
    /// `fsUUID`, `fsLabel` and `fatSerial`.
    file_system: FileSystemIdentity,
    /// `gptDiskUuid`.
    gpt_disk_uuid: Option<Uuid>,
    /// `order`.
    order: Option<Order>,
    /// `complete`.
    complete: Option<Complete>,
    /// `features`.
    features: Option<Features>,
    /// The first field the record has that only the root file object may
    /// have.
    root_only_field: Option<Field>,
    /// The fields the record states that the object holds as none.
    vacant: Vacant,
}

/// The fields a record states with a value that a [`FileObject`] holds as
/// none: `inodeToken` 0, which says that a file has one name, and
/// `contents` that are an empty array. Only a field that is null is not
/// there, as the specification has it, so these are held to the rules of
/// their fields all the same: the objects that may have them, and the
/// feature they belong to. A regular file cannot have contents without an
/// entry: missing ones imply a file of its name, and these imply none. A
/// directory can, where they say what missing ones do. A writer writes
/// neither, and the objects it is given have none.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Vacant {
    inode_token: bool,
    contents: bool,
}

impl Vacant {
    /// No such field, as of an object that no record holds.
    pub(crate) const NONE: Vacant = Vacant {
        inode_token: false,
        contents: false,
    };

    /// Whether the record states `field`, one that belongs to a feature on
    /// an object of the type `inode_type`. Contents belong to one on a
    /// symbolic link only.
    pub(crate) fn has_feature_field(self, field: Field, inode_type: InodeType) -> bool {
        match field {
            Field::InodeToken => self.inode_token,
            Field::Contents => self.contents && inode_type == InodeType::Symlink,
            _ => false,
        }
    }
}

impl Draft {
    /// The draft of a record no member of which was read yet.
    fn new() -> Draft {
        Draft {
            object: Box::new(FileObject::new(NameBuf::default())),
            name: None,
            invalid_name: None,
            inode_type: None,
            file_system: FileSystemIdentity::default(),
            gpt_disk_uuid: None,
            order: None,
            complete: None,
            features: None,
            root_only_field: None,
            vacant: Vacant::NONE,
        }
    }

    /// The name the record gives, valid or not.
    fn stated_name(&self) -> Option<&str> {
        if !self.object.name().is_root() {
            return Some(self.object.name().as_str());
        }
        self.name.as_deref().map(Name::as_str).or(self.invalid_name.as_deref())
    }

    /// The fields of a partition, which are made when the first of them is
    /// read.
    fn gpt(&mut self) -> &mut GptPartition {
        self.object.gpt_or_insert_default()
    }

    /// Checks the draft of the first record as the root file object: it
    /// has no name, is a directory and has none of the fields only the
    /// other file objects have. [`RootObject::check_consistency`] checks
    /// its fields against each other.
    fn check_root(&self) -> Result<(), Error> {
        if self.name.is_some() {
            return Err(Error::root_has_name());
        }
        if !matches!(self.inode_type, None | Some(InodeType::Directory)) {
            return Err(Error::root_not_directory());
        }
        match self.object.file_only_field(self.vacant) {
            Some(field) => Err(Error::manifest(
                ManifestProblem::FieldNotPermitted,
                format!("'{}' is not permitted on the root file object", field),
            )
            .at(field)),
            None => Ok(()),
        }
    }

    /// The root file object the draft of the first record holds, once
    /// [`Draft::check_root`] found nothing wrong with it.
    fn into_root(mut self) -> RootObject {
        RootObject {
            inode: std::mem::take(self.object.inode_mut()),
            file_system: self.file_system,
            gpt_disk_uuid: self.gpt_disk_uuid,
            order: self.order,
            complete: self.complete.unwrap_or_default(),
            features: self.features.unwrap_or(Features::DEFAULT),
            validity_window: self.object.validity_window(),
            extensions: self.object.take_extensions(),
        }
    }

    /// Makes the draft the file object of the record with the number
    /// `record_number`, one after the root file object: checks its fields
    /// against its inode type and against each other, and fills in what
    /// follows from them.
    fn finish(&mut self, record_number: u64) -> Result<(), Error> {
        let Some(name) = self.name.take() else {
            return Err(Error::no_name().in_record(record_number));
        };
        let object = &mut *self.object;
        object.set_name(name);
        object.put_inode_type(self.inode_type.unwrap_or(InodeType::Regular));
        let subject = Subject::new(object, record_number);
        object.check_permitted_fields(self.vacant, subject)?;
        if let Some(field) = self.root_only_field {
            return Err(Error::manifest(
                ManifestProblem::FieldNotPermitted,
                subject.says(format_args!("'{}' is only permitted on the root file object", field)),
            )
            .at(field));
        }
        // Missing contents imply a file of the name of a regular file, as
        // the specification has it, and contents without an entry imply
        // none, so nothing would say where its data is.
        if self.vacant.contents && object.inode_type() == InodeType::Regular {
            return Err(Error::manifest(
                ManifestProblem::InvalidContents,
                subject.says("'contents' of a regular file has no entries, and implies no file"),
            )
            .at(Field::Contents));
        }
        // The contents objects were checked when they were read, and hold
        // what follows from their fields.
        let data = object.check_consistency(subject, object.contents().iter().map(ContentsObject::data))?;
        object.fill_in_data(data);
        Ok(())
    }
}

// The rules for the fields of the objects, which the reader holds what it
// reads to and the writer what it writes. Each check names the object in
// its error with `subject`.

impl FileObject {
    /// Checks that the object has no field its inode type does not permit:
    /// a size, contents objects or a hash on anything but a regular file, a
    /// symbolic link or a directory, device numbers on anything but a
    /// device, an access mode on a symbolic link, an inode token on a
    /// directory, the fields of a partition on anything but a regular file,
    /// and flags on anything but a regular file or a directory. The fields
    /// `vacant` that the record of the object states count as well.
    pub(crate) fn check_permitted_fields(&self, vacant: Vacant, subject: Subject<'_>) -> Result<(), Error> {
        let inode_type = self.inode_type();
        let not_permitted = |message: String| Error::manifest(ManifestProblem::FieldNotPermitted, message);
        if self.size().is_some() && !inode_type.has_data() {
            return Err(
                not_permitted(subject.says(format_args!("'size' is not permitted on a {}", inode_type)))
                    .at(Field::Size),
            );
        }
        if (self.major().is_some() || self.minor().is_some()) && !inode_type.is_device() {
            return Err(not_permitted(subject.says(format_args!(
                "'major' and 'minor' are not permitted on a {}",
                inode_type
            )))
            .at(Field::Major));
        }
        if self.inode().mode().is_some() && inode_type == InodeType::Symlink {
            return Err(not_permitted(subject.says("'mode' is not permitted on a symlink")).at(Field::Mode));
        }
        if (self.inode_token().is_some() || vacant.inode_token) && inode_type == InodeType::Directory {
            return Err(
                not_permitted(subject.says("'inodeToken' is not permitted on a directory")).at(Field::InodeToken),
            );
        }
        if (!self.contents().is_empty() || vacant.contents || self.sha256().is_some()) && !inode_type.has_data() {
            return Err(not_permitted(subject.says(format_args!(
                "'contents' and 'sha256' are not permitted on a {}",
                inode_type
            )))
            .at(Field::Contents));
        }
        if inode_type != InodeType::Regular {
            if let Some(field) = self.gpt().and_then(GptPartition::first_field) {
                return Err(not_permitted(
                    subject.says(format_args!("'{}' is not permitted on a {}", field, inode_type)),
                )
                .at(field));
            }
        }
        match self.unpermitted_flag() {
            Some(field) => Err(Error::unpermitted_flag(self, field, subject)),
            None => Ok(()),
        }
    }

    /// The first field the object has that only the file objects after the
    /// root file object have, in the order a reader finds them in the
    /// record of a root: the size and the hash of a file but what a reader
    /// filled in, its contents and its inode token, also where `vacant`
    /// says a record states them as none, its device numbers, the fields of
    /// a partition and the DOS attributes. A reader refuses a root with such
    /// a field for the first, and so do the writers of the C API, which
    /// hold the root as a file object, with [`Vacant::NONE`].
    pub(crate) fn file_only_field(&self, vacant: Vacant) -> Option<Field> {
        let stated = |field, has: bool| has && !self.filled_in().contains(field);
        [
            (Field::Size, stated(Field::Size, self.size().is_some())),
            (Field::Sha256, stated(Field::Sha256, self.sha256().is_some())),
            (Field::Contents, !self.contents().is_empty() || vacant.contents),
            (Field::InodeToken, self.inode_token().is_some() || vacant.inode_token),
            (Field::Major, self.major().is_some()),
            (Field::Minor, self.minor().is_some()),
        ]
        .into_iter()
        .find_map(|(field, has)| has.then_some(field))
        .or_else(|| self.gpt().and_then(GptPartition::first_field))
        .or_else(|| self.dos_flags().feature_fields().map(|(field, _)| field).next())
    }

    /// Fills in what follows from the contents objects, as a reader does:
    /// what each of them says of its own data, and the size and the hash of
    /// the data of the object. Only a contents object a reader takes gives
    /// anything: one whose values a reader takes, see
    /// [`ContentsObject::check_values`], and whose fields agree with each
    /// other. Where one of them does not, nothing is filled in for the
    /// object either, as a reader refuses its record and a writer refuses
    /// the object. Where there are more than [`MAX_CONTENTS`] of them,
    /// nothing is filled in at all, neither for the object nor for any of
    /// them. Nothing is filled in for an object of a type that has no data,
    /// which a writer refuses with any of them. `readOnly` and `mode` play no
    /// part, as the size and the hash follow from neither, see
    /// [`FileObject::check_data`]. What the last fill-in found is kept where
    /// only adds changed the contents objects since, see [`ContentsChecked`]:
    /// a contents object is checked once, and a literal that agreed with the
    /// same hash is not hashed again.
    pub(crate) fn fill_in_from_contents(&mut self) {
        if !self.inode_type().has_data() {
            return;
        }
        // A reader refuses the record of an object with more than
        // MAX_CONTENTS contents objects, and nothing follows from them.
        if self.contents().len() > MAX_CONTENTS {
            return;
        }
        // The object is in no record, and what is wrong with it is not
        // shown.
        let subject = Subject::new(self, None);
        // The contents objects that the last fill-in checked are as it left
        // them, as nothing but adds changed them since. So only those that
        // were added after them are checked and filled in.
        let before = self.contents_checked();
        let data: Vec<_> = self.contents()[before.count..]
            .iter()
            .map(|contents| {
                contents
                    .check_values(subject)
                    .and_then(|()| contents.check_consistency(subject))
                    .ok()
            })
            .collect();
        let refused = before.refused || data.iter().any(Option::is_none);
        let (contents, checked) = self.contents_checked_mut();
        for (contents, data) in contents[before.count..].iter_mut().zip(data) {
            if let Some(data) = data {
                contents.fill_in(data);
            }
        }
        *checked = ContentsChecked {
            count: contents.len(),
            refused,
            literals: None,
        };
        // A contents object a reader refuses gives nothing for the object
        // either. A reader refuses its record.
        if refused {
            return;
        }
        let subject = Subject::new(self, None);
        let contents_data = self.contents().iter().map(ContentsObject::data);
        let Ok(data) = self.check_sizes_and_hashes(subject, contents_data.clone()) else {
            return;
        };
        if let Some(sha256) = data.sha256 {
            // A literal that agreed with the same hash, as the part of the
            // same size, still does, and is not hashed again.
            let literals = Some((self.size(), sha256));
            let agreed = if literals == before.literals { before.count } else { 0 };
            if self.check_literals(sha256, contents_data, agreed, subject).is_err() {
                return;
            }
            self.contents_checked_mut().1.literals = literals;
        }
        self.fill_in_data(data);
    }

    /// Checks that the fields of the object agree with each other, as the
    /// specification requires: `readOnly` and `mode`, the size and the
    /// hash of the object and those of its contents objects, and the hash
    /// of the object and the data in its literals. `contents_data` gives
    /// what each contents object says of its data, in their order: what
    /// [`ContentsObject::check_consistency`] returned for it, or what its
    /// fields hold once a reader checked and filled it in. Returns the size
    /// and the hash of the data of the object: those it gives, and those
    /// that follow from its contents objects and from each other. Whether
    /// `gptFlags` agrees with the fields that give its flags one by one
    /// depends on what the manifest records, see
    /// [`FileObject::check_partition_flags`].
    pub(crate) fn check_consistency(
        &self,
        subject: Subject<'_>,
        contents_data: impl Iterator<Item = ContentsData> + Clone,
    ) -> Result<SizeAndHash, Error> {
        self.inode().check_read_only(subject)?;
        self.check_data(subject, contents_data)
    }

    /// What [`FileObject::check_consistency`] checks of the data alone: the
    /// size and the hash of the object, those of its contents objects, and
    /// the data in its literals, but not `readOnly` and `mode`, which none
    /// of them follow from. Returns the size and the hash of the data, as
    /// that does.
    fn check_data(
        &self,
        subject: Subject<'_>,
        contents_data: impl Iterator<Item = ContentsData> + Clone,
    ) -> Result<SizeAndHash, Error> {
        let data = self.check_sizes_and_hashes(subject, contents_data.clone())?;
        if let Some(sha256) = data.sha256 {
            self.check_literals(sha256, contents_data, 0, subject)?;
        }
        Ok(data)
    }

    /// What [`FileObject::check_data`] checks but for the data in the
    /// literals: the size and the hash of the object and those of its
    /// contents objects. Returns the size and the hash of the data, as that
    /// does.
    fn check_sizes_and_hashes(
        &self,
        subject: Subject<'_>,
        contents_data: impl Iterator<Item = ContentsData>,
    ) -> Result<SizeAndHash, Error> {
        // The size and the hash of the object and those of its contents
        // objects have to agree where they are about the same data. A part
        // of the data of a contents object, of the size the object gives,
        // has to fit into it. Without a size of the object, a contents
        // object gives it: the rest of its data from the offset on, and
        // every contents object that gives one has to give the same. A
        // contents object that is all of the data gives its hash.
        let mut data = SizeAndHash {
            size: self.size(),
            sha256: self.sha256(),
        };
        for (contents, contents_data) in self.contents().iter().zip(contents_data) {
            let original = contents_data.original;
            let Some(total) = original.size else {
                continue;
            };
            // The offset of a contents object that passed its own check is
            // inside the data.
            let Some(rest) = total.checked_sub(contents.offset) else {
                return Err(Error::offset_beyond_data(subject, contents.offset, total));
            };
            match (self.size(), data.size) {
                (Some(stated), _) => {
                    if contents.offset.checked_add(stated).is_none_or(|end| end > total) {
                        return Err(Error::manifest(
                            ManifestProblem::Contradiction,
                            subject.says(format_args!(
                                "offset {} plus size {} exceeds the contents size {}",
                                contents.offset, stated, total
                            )),
                        )
                        .at(Field::Offset));
                    }
                }
                (None, None) => data.size = Some(rest),
                (None, Some(given)) => {
                    if given != rest {
                        return Err(Error::manifest(
                            ManifestProblem::Contradiction,
                            subject.says(format_args!("contents objects give the sizes {} and {}", given, rest)),
                        )
                        .at(Field::Contents));
                    }
                }
            }
            // The size of the object is known from here on.
            let whole = contents.offset == 0 && original.size == data.size;
            match (original.sha256.filter(|_| whole), data.sha256) {
                (Some(hash), Some(known)) if hash != known => {
                    return Err(Error::manifest(
                        ManifestProblem::Contradiction,
                        subject.says("object and contents hashes differ"),
                    )
                    .at(Field::Sha256));
                }
                (Some(hash), None) => data.sha256 = Some(hash),
                _ => {}
            }
        }
        // What the size and the hash were given or follow from has to agree.
        data.reconcile()
            .map_err(|conflict| conflict.into_error(subject, Field::Sha256, Field::Size))?;
        Ok(data)
    }

    /// The data of the file in the literal `literal`: from `offset` on, as
    /// many bytes as the object says it has. An offset or a size beyond the
    /// literal takes all there is, which the size of the object then finds.
    fn data_in_literal<'a>(&self, literal: &'a [u8], offset: u64) -> &'a [u8] {
        let offset = usize::try_from(offset).unwrap_or(usize::MAX);
        let data = literal.get(offset..).unwrap_or(&[]);
        match self.size().map(usize::try_from) {
            Some(Ok(size)) => data.get(..size).unwrap_or(data),
            _ => data,
        }
    }

    /// Checks that the data of the object in each of its literals without an
    /// encoding has the hash `sha256`, the one
    /// [`FileObject::check_consistency`] found for the object, from contents
    /// object number `from` on. The data is the part of the literal from the
    /// offset on, as long as the object is, see
    /// [`FileObject::data_in_literal`]. `contents_data` gives what each
    /// contents object says of its data. A literal that is all of the data
    /// and has a hash of its own was held against that hash, which the hash
    /// of the object agrees with, and is not hashed again.
    fn check_literals(
        &self,
        sha256: Sha256,
        contents_data: impl Iterator<Item = ContentsData>,
        from: usize,
        subject: Subject<'_>,
    ) -> Result<(), Error> {
        for (contents, contents_data) in self.contents().iter().zip(contents_data).skip(from) {
            let Some(literal) = contents.literal().filter(|_| contents.encoding.is_none()) else {
                continue;
            };
            let part = self.data_in_literal(literal, contents.offset);
            if part.len() == literal.len() && contents_data.original.sha256.is_some() {
                continue;
            }
            if Sha256::digest(part) != sha256 {
                return Err(Error::manifest(
                    ManifestProblem::Contradiction,
                    subject.says(format_args!(
                        "the data in literal contents does not match '{}'",
                        Field::Sha256
                    )),
                )
                .at(Field::Literal));
            }
        }
        Ok(())
    }

    /// Checks that the attribute flags of the partition the object
    /// describes agree where they are given twice: all of them in
    /// `gptFlags`, and one each in `gptFlagNoAuto`, `gptFlagGrowFileSystem`
    /// and `readOnly`. Where `features`, which the manifest records, has
    /// the feature of one of the last three, an object without the field
    /// counts as having its flag cleared. An object without `gptFlags`
    /// contradicts none of them: where the manifest records `gpt-flags`, it
    /// has only those flags set whose fields are true, see
    /// [`GptPartition`]. What a reader filled in is not in the record of
    /// the object, and counts as not there, so `features` say what it
    /// stands for, as they do for `readOnly`.
    pub(crate) fn check_partition_flags(&self, features: Features, subject: Subject<'_>) -> Result<(), Error> {
        let gpt = self.gpt();
        let Some(flags) = gpt.and_then(GptPartition::stated_flags) else {
            return Ok(());
        };
        let one_each = [
            (
                Field::GptFlagNoAuto,
                gpt.and_then(GptPartition::stated_flag_no_auto),
                Features::GPT_FLAG_NO_AUTO,
                GptPartition::FLAG_NO_AUTO,
            ),
            (
                Field::GptFlagGrowFileSystem,
                gpt.and_then(GptPartition::stated_flag_grow_file_system),
                Features::GPT_FLAG_GROW_FILE_SYSTEM,
                GptPartition::FLAG_GROW_FILE_SYSTEM,
            ),
            (
                Field::ReadOnly,
                self.inode().stated_read_only(),
                Features::READ_ONLY,
                GptPartition::FLAG_READ_ONLY,
            ),
        ];
        for (field, stated, feature, flag) in one_each {
            let set = stated.or(features.contains(feature).then_some(false));
            if set.is_none_or(|set| set == (flags & flag != 0)) {
                continue;
            }
            // The error is about gptFlags, which the object has. Where the
            // other field is missing, the message says what that stands
            // for.
            let mut message = subject.says(format_args!(
                "'{}' and '{}' contradict each other",
                Field::GptFlags,
                field
            ));
            if stated.is_none() {
                message = format!(
                    "{} ('{}' is not there, which means false as the manifest lists '{}')",
                    message,
                    field,
                    feature.names().next().unwrap_or_default()
                );
            }
            return Err(Error::manifest(ManifestProblem::Contradiction, message).at(Field::GptFlags));
        }
        Ok(())
    }

    /// Whether `id` is a user or a group ID a manifest can have: any but the
    /// two that stand for no ID.
    pub(crate) fn is_valid_id(id: u32) -> bool {
        id != INVALID_ID && id != INVALID_ID_16
    }

    /// The user or group ID `id`, the value of `field`, if it is one. The
    /// two IDs that stand for no ID are none.
    pub(crate) fn check_id(field: Field, id: u64, subject: Subject<'_>) -> Result<u32, Error> {
        match u32::try_from(id) {
            Ok(id) if FileObject::is_valid_id(id) => Ok(id),
            _ => Err(Error::manifest(
                ManifestProblem::FieldOutOfRange,
                subject.says(format_args!("{} {} is out of range", field, id)),
            )
            .at(field)),
        }
    }

    /// The number `number`, the value of `field`, a size, a time or a
    /// device number, if a manifest can have it: any but u64::MAX. The C
    /// API takes that for none of each of these fields, see
    /// UAPI16_SIZE_NONE, UAPI16_TIME_NONE and UAPI16_DEVICE_NONE, so no
    /// manifest has it, as none has an ID that stands for no ID, and what
    /// a reader hands out goes back to a setter of C as it is.
    pub(crate) fn check_number(field: Field, number: u64, subject: Subject<'_>) -> Result<u64, Error> {
        if number == u64::MAX {
            return Err(Error::manifest(
                ManifestProblem::FieldOutOfRange,
                subject.says(format_args!("{} {} is out of range", field, number)),
            )
            .at(field));
        }
        Ok(number)
    }

    /// Whether `name` can be the name of a user or of a group. systemd's
    /// relaxed rules take anything that is not obviously broken or a number
    /// in disguise.
    pub(crate) fn is_owner_name(name: &str) -> bool {
        let digits = name.strip_prefix('-').unwrap_or(name);
        !(name.is_empty()
            || name.starts_with(' ')
            || name.ends_with(' ')
            || name == "."
            || name == ".."
            || name.chars().any(|c| c.is_ascii_control() || c == ':' || c == '/')
            || digits.bytes().all(|b| b.is_ascii_digit()))
    }

    /// Checks `name`, the value of `field`, as the name of a user or of a
    /// group, see [`FileObject::is_owner_name`].
    pub(crate) fn check_owner_name(field: Field, name: &str, subject: Subject<'_>) -> Result<(), Error> {
        if !FileObject::is_owner_name(name) {
            return Err(Error::manifest(
                ManifestProblem::WrongFieldType,
                subject.says(format_args!("{} '{}' is not a valid name", field, name.escape_debug())),
            )
            .at(field));
        }
        Ok(())
    }

    /// Whether `name` can be the name of an extended attribute: it is not
    /// empty and has no control character.
    pub(crate) fn is_xattr_name(name: &str) -> bool {
        !name.is_empty() && !name.chars().any(|c| c.is_ascii_control())
    }

    /// Checks `name` as the name of an extended attribute, see
    /// [`FileObject::is_xattr_name`].
    pub(crate) fn check_xattr_name(name: &str, subject: Subject<'_>) -> Result<(), Error> {
        if !FileObject::is_xattr_name(name) {
            return Err(Error::manifest(
                ManifestProblem::InvalidExtendedAttributes,
                subject.says(format_args!(
                    "invalid extended attribute name '{}'",
                    name.escape_debug()
                )),
            )
            .at(Field::ExtendedAttributes));
        }
        Ok(())
    }
}

impl RootObject {
    /// Checks that the fields of the root file object, which `subject`
    /// names, agree with each other, as the specification requires:
    /// `readOnly` and `mode`.
    pub(crate) fn check_consistency(&self, subject: Subject<'_>) -> Result<(), Error> {
        self.inode.check_read_only(subject)
    }
}

impl InodeAttributes {
    /// Checks that `readOnly` and `mode` agree where the attributes have
    /// both: the file is read-only if nobody has write permission. A
    /// `readOnly` a reader filled in is not one the attributes have, see
    /// [`FilledIn`](crate::FilledIn).
    fn check_read_only(&self, subject: Subject<'_>) -> Result<(), Error> {
        match (self.stated_read_only(), self.mode()) {
            (Some(read_only), Some(mode)) if read_only == mode.is_writable() => Err(Error::manifest(
                ManifestProblem::Contradiction,
                subject.says("'readOnly' and 'mode' contradict each other"),
            )
            .at(Field::ReadOnly)),
            _ => Ok(()),
        }
    }
}

impl ContentsObject {
    /// Checks that the fields of the contents object agree with each
    /// other, as the specification requires, and returns what they say of
    /// its data with what follows from them: a literal gives the size of
    /// the stored data, and without an encoding the stored data is the
    /// data. A size of 0 and the hash of no data go together. `httpHeaders`
    /// come with a URL only, and the offset is inside the data. A literal
    /// has the hash given for the data as it is stored. `subject` names the
    /// file object the contents object belongs to.
    pub(crate) fn check_consistency(&self, subject: Subject<'_>) -> Result<ContentsData, Error> {
        if !self.http_headers.is_empty() && self.url().is_none() {
            return Err(ContentsObject::headers_without_url(subject));
        }
        let mut data = self.data();
        // A literal is as large as the data as it is stored, and without
        // an encoding that is the data.
        if let ContentsLocation::Literal(literal) = &self.location {
            let len = literal.len() as u64;
            let original = data.original.size.filter(|_| self.encoding.is_none());
            if let Some(size) = [data.encoded.size, original]
                .into_iter()
                .flatten()
                .find(|&size| size != len)
            {
                return Err(Error::manifest(
                    ManifestProblem::Contradiction,
                    subject.says(format_args!("literal contents are {} bytes, not {}", len, size)),
                )
                .at(Field::Literal));
            }
            data.encoded.size = Some(len);
            if self.encoding.is_none() {
                data.original.size = Some(len);
            }
        }
        data.encoded
            .reconcile()
            .map_err(|conflict| conflict.into_error(subject, Field::EncodedSha256, Field::EncodedSize))?;
        data.original
            .reconcile()
            .map_err(|conflict| conflict.into_error(subject, Field::OriginalSha256, Field::OriginalSize))?;
        if self.encoding.is_none() {
            // Without an encoding the encoded and the original data are the same.
            let ContentsData { encoded, original } = &mut data;
            match (encoded.size, original.size) {
                (Some(a), Some(b)) if a != b => {
                    return Err(Error::manifest(
                        ManifestProblem::Contradiction,
                        subject.says("encoded and original size differ without an encoding"),
                    )
                    .at(Field::EncodedSize));
                }
                (Some(a), None) => original.size = Some(a),
                (None, Some(b)) => encoded.size = Some(b),
                _ => {}
            }
            match (encoded.sha256, original.sha256) {
                (Some(a), Some(b)) if a != b => {
                    return Err(Error::manifest(
                        ManifestProblem::Contradiction,
                        subject.says("encoded and original hash differ without an encoding"),
                    )
                    .at(Field::EncodedSha256));
                }
                (Some(a), None) => original.sha256 = Some(a),
                (None, Some(b)) => encoded.sha256 = Some(b),
                _ => {}
            }
        }
        if let Some(total) = data.original.size {
            if self.offset > total {
                return Err(Error::offset_beyond_data(subject, self.offset, total));
            }
        }
        // A literal is the data as it is stored. Its hash is the encoded
        // hash, and without an encoding the original hash, which is the
        // same by now. The original hash of an encoded literal is that of
        // the decoded data, which is not checked.
        if let (Some(literal), Some(sha256)) = (self.literal(), data.encoded.sha256) {
            if Sha256::digest(literal) != sha256 {
                let given = match self.encoded_sha256 {
                    Some(_) => Field::EncodedSha256,
                    None => Field::OriginalSha256,
                };
                return Err(Error::manifest(
                    ManifestProblem::Contradiction,
                    subject.says(format_args!("literal contents do not match '{}'", given)),
                )
                .at(Field::Literal));
            }
        }
        Ok(data)
    }

    /// What is wrong with `httpHeaders` on a contents object without
    /// `url`, which belongs to the file object `subject` names.
    fn headers_without_url(subject: Subject<'_>) -> Error {
        Error::manifest(
            ManifestProblem::InvalidContents,
            subject.says("'httpHeaders' is only permitted with 'url'"),
        )
        .at(Field::HttpHeaders)
    }

    /// What the contents object says of its data, as its fields hold it.
    fn data(&self) -> ContentsData {
        ContentsData {
            encoded: SizeAndHash {
                size: self.encoded_size,
                sha256: self.encoded_sha256,
            },
            original: SizeAndHash {
                size: self.original_size,
                sha256: self.original_sha256,
            },
        }
    }

    /// Fills in what follows from the fields of the contents object, `data`
    /// from [`ContentsObject::check_consistency`], and notes what it filled in.
    fn fill_in(&mut self, data: ContentsData) {
        let given = [
            self.encoded_size.is_some(),
            self.encoded_sha256.is_some(),
            self.original_size.is_some(),
            self.original_sha256.is_some(),
        ];
        let known = [
            (Field::EncodedSize, data.encoded.size.is_some()),
            (Field::EncodedSha256, data.encoded.sha256.is_some()),
            (Field::OriginalSize, data.original.size.is_some()),
            (Field::OriginalSha256, data.original.sha256.is_some()),
        ];
        for ((field, known), given) in known.into_iter().zip(given) {
            if known && !given {
                self.filled_in.insert(field);
            }
        }
        (self.encoded_size, self.encoded_sha256) = (data.encoded.size, data.encoded.sha256);
        (self.original_size, self.original_sha256) = (data.original.size, data.original.sha256);
    }

    /// Checks `url` as the URL of the data: an absolute URI, as RFC 3986
    /// has it, which starts with its scheme and a colon. A scheme is a
    /// letter, and letters, digits, "+", "-" and "." after it. The
    /// specification has http and https alone, but this takes any scheme,
    /// so that a URL of another one fails its contents object and not the
    /// manifest. A consumer refuses it.
    pub(crate) fn check_url(url: &str, subject: Subject<'_>) -> Result<(), Error> {
        let absolute = url.split_once(':').is_some_and(|(scheme, _)| {
            let mut bytes = scheme.bytes();
            bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
                && bytes.all(|b| b.is_ascii_alphanumeric() || URL_SCHEME_SYMBOLS.contains(&b))
        });
        if !absolute {
            return Err(Error::manifest(
                ManifestProblem::InvalidContents,
                subject.says(format_args!(
                    "contents URL '{}' is not an absolute URI",
                    url.escape_debug()
                )),
            )
            .at(Field::Url));
        }
        Ok(())
    }

    /// Checks `encoding` as the encoding of the data: the name of a content
    /// coding of HTTP, in lower case. HTTP does not tell upper case from
    /// lower case, so a reader lowers the case of what it reads first. The
    /// name of the one that stands for none, identity, is taken too, so
    /// that it fails its contents object and not the manifest. A consumer
    /// refuses it.
    pub(crate) fn check_encoding(encoding: &str, subject: Subject<'_>) -> Result<(), Error> {
        let wrong = if encoding.is_empty() {
            "is not permitted"
        } else if encoding.bytes().any(|b| b.is_ascii_uppercase()) {
            "is not in lower case"
        } else {
            return Ok(());
        };
        Err(Error::manifest(
            ManifestProblem::InvalidContents,
            subject.says(format_args!("encoding '{}' {}", encoding.escape_debug(), wrong)),
        )
        .at(Field::Encoding))
    }

    /// Checks `headers` as the header fields of the requests for the data
    /// at a URL: a name is a token as RFC 9110 has it, and none comes twice
    /// in any case. A value has no line break.
    pub(crate) fn check_headers<'h>(
        headers: impl IntoIterator<Item = &'h (String, WipedString)>,
        subject: Subject<'_>,
    ) -> Result<(), Error> {
        let mut names = HashSet::new();
        for (name, value) in headers {
            let token = !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || TOKEN_SYMBOLS.contains(&b));
            let problem = if !token {
                format!("'{}' is not the name of an HTTP header field", name.escape_debug())
            } else if value.contains(LINE_BREAKS) {
                format!(
                    "the value of HTTP header field '{}' has a line break",
                    name.escape_debug()
                )
            } else if !names.insert(name.to_ascii_lowercase()) {
                format!("HTTP header field '{}' is given twice", name.escape_debug())
            } else {
                continue;
            };
            return Err(Error::manifest(ManifestProblem::InvalidContents, subject.says(problem)).at(Field::HttpHeaders));
        }
        Ok(())
    }
}

impl GptPartition {
    /// The first field of the partition that is set, of `gptLabel`,
    /// `gptUuid`, `gptTypeUuid`, `gptFlags`, `gptFlagNoAuto` and
    /// `gptFlagGrowFileSystem`. One a reader filled in is not in the record
    /// of the object, and does not count, as the flags of an inode do not
    /// that a reader filled in.
    pub(crate) fn first_field(&self) -> Option<Field> {
        [
            Field::GptLabel,
            Field::GptUuid,
            Field::GptTypeUuid,
            Field::GptFlags,
            Field::GptFlagNoAuto,
            Field::GptFlagGrowFileSystem,
        ]
        .into_iter()
        .find(|&field| self.has_feature_field(field))
    }

    /// Checks `label` as a partition label: it has no control characters
    /// and no more UTF-16 units than the partition table has room for.
    pub(crate) fn check_label(label: &str, subject: Subject<'_>) -> Result<(), Error> {
        if label.chars().any(char::is_control) || label.encode_utf16().nth(GptPartition::MAX_LABEL_LEN).is_some() {
            return Err(Error::manifest(
                ManifestProblem::WrongFieldType,
                subject.says(format_args!(
                    "'{}' is not a valid GPT partition label",
                    label.escape_debug()
                )),
            )
            .at(Field::GptLabel));
        }
        Ok(())
    }
}

impl FileSystemIdentity {
    /// Checks `label` as the label of a file system, see
    /// [`FileSystemIdentity::is_valid_label`].
    pub(crate) fn check_label(label: &str, subject: Subject<'_>) -> Result<(), Error> {
        if !FileSystemIdentity::is_valid_label(label) {
            return Err(Error::manifest(
                ManifestProblem::WrongFieldType,
                subject.says(format_args!(
                    "'{}' is not a valid file system label",
                    label.escape_debug()
                )),
            )
            .at(Field::FsLabel));
        }
        Ok(())
    }
}

/// The number of the first record of a manifest, the one that holds the
/// root file object.
pub(crate) const ROOT_RECORD: u64 = 0;

/// Reads one record, member by member, into the object it holds.
pub(crate) struct RecordDecoder<'a> {
    /// The record.
    text: &'a str,
    /// What holds the JSON of the record to the rules of a manifest.
    json: Strict<'a>,
    /// The number of the record, for what is said about it.
    record_number: u64,
    /// The first error found in a field.
    first_error: Option<Error>,
    /// The error of the first key of the object of the record that fails
    /// the record whatever it holds: one that is not printable ASCII, or
    /// that only differs from `mediaType` by case, see
    /// [`RecordDecoder::read`].
    key_error: Option<Error>,
    /// The extension fields of the record as it has them, until its media
    /// type says whose fields they are.
    extensions: Vec<RawExtension<'a>>,
}

/// An extension field as a record has it, before the media type of the
/// record says whose field it is.
struct RawExtension<'a> {
    /// The number of the contents object it is a field of, or None for a
    /// field of the object of the record.
    contents: Option<usize>,
    name: ExtensionName,
    /// The value, a part of the record, as the record has it.
    value: &'a RawValue,
}

/// A record that was read as a file object, before its media type said
/// whether it is one.
struct Candidate {
    draft: Draft,
    record_number: u64,
    first_error: Option<Error>,
}

impl Candidate {
    /// The root file object the first record holds, or what is wrong with
    /// it.
    fn into_root_object(mut self) -> Result<RootObject, Error> {
        let checked = match self.first_error.take() {
            Some(e) => Err(e),
            None => self.draft.check_root(),
        };
        checked.map_err(|e| self.annotate(e))?;
        let root = self.draft.into_root();
        let checked = root.check_consistency(Subject::root(Some(ROOT_RECORD)));
        checked.map_err(|e| e.in_record(self.record_number).named(Name::ROOT.as_str()))?;
        Ok(root)
    }

    /// The file object the record holds with the fields the record states
    /// that it holds as none, or what is wrong with it.
    fn into_file_object(mut self) -> Result<(Box<FileObject>, Vacant), Error> {
        let finished = match self.first_error.take() {
            Some(e) => Err(e),
            None => self.draft.finish(self.record_number),
        };
        finished.map_err(|e| self.annotate(e))?;
        Ok((self.draft.object, self.draft.vacant))
    }

    /// Annotates `error` as an error about the record: with its number, and
    /// with the name of the object as the record states it, or with the
    /// empty name of the root for the first record, which states none.
    fn annotate(&self, error: Error) -> Error {
        let error = error.in_record(self.record_number);
        match self.draft.stated_name() {
            Some(name) => error.named(name),
            None if self.record_number == ROOT_RECORD => error.named(Name::ROOT.as_str()),
            None => error,
        }
    }
}

/// A value of a record as a field takes it: its type, and what it holds
/// where a field can take that. What a [`Part`] made of an array or an
/// object is a `T`.
enum Value<'a, T> {
    /// `null`. A field that is null is not there.
    Null,
    Bool(bool),
    /// A number without sign, fraction and exponent that fits into 64
    /// bits.
    Unsigned(u64),
    String(Cow<'a, str>),
    /// What a part made of an array or an object.
    Part(T),
    /// Any other number, and an array or an object the part read through.
    Other,
}

/// What a [`Part`] parsed: the value it read, or the error that ended the
/// read.
type Parsed<'a, T, E> = Result<Value<'a, T>, E>;

impl<'a, T> From<Value<'a, T>> for StringMember<'a> {
    fn from(value: Value<'a, T>) -> StringMember<'a> {
        match value {
            Value::Null => StringMember::Absent,
            Value::String(text) => StringMember::String(text),
            _ => StringMember::NotString,
        }
    }
}

impl MediaType {
    /// What the `mediaType` `value` says the record is. None is a media
    /// type that is not a string.
    fn from_value<T>(value: Value<'_, T>) -> Option<MediaType> {
        let Value::String(media_type) = value else {
            return None;
        };
        Some(match media_type.as_ref() {
            MANIFEST_MEDIA_TYPE => MediaType::Manifest,
            SIGNATURE_MEDIA_TYPE => MediaType::Signature,
            TRAILER_MEDIA_TYPE => MediaType::Trailer,
            _ => MediaType::Other,
        })
    }
}

/// A part of a record that is an array or an object: the record itself,
/// and the fields that have elements or members. A [`RecordDecoder`] reads
/// a value with a part, and the part reads the array or the object. An
/// array or an object the part does not read is read through, and so is a
/// member or an element the part passes over. Their keys and strings are
/// held to the rules of a manifest all the same.
trait Part<'a>: Sized {
    /// What the part makes of what it reads.
    type Value;

    /// Reads the array `seq` hands out.
    fn array<A: SeqAccess<'a>>(self, decoder: &mut RecordDecoder<'a>, seq: A) -> Parsed<'a, Self::Value, A::Error> {
        Skip(&mut decoder.json).visit_seq(seq).map(|()| Value::Other)
    }

    /// Reads the object `map` hands out.
    fn object<A: MapAccess<'a>>(self, decoder: &mut RecordDecoder<'a>, map: A) -> Parsed<'a, Self::Value, A::Error> {
        Skip(&mut decoder.json).visit_map(map).map(|()| Value::Other)
    }
}

/// Reads a value of a record, whatever its type is, and an array or an
/// object with `part`.
struct ValueSeed<'r, 'a, P> {
    decoder: &'r mut RecordDecoder<'a>,
    part: P,
}

impl<'a, P: Part<'a>> DeserializeSeed<'a> for ValueSeed<'_, 'a, P> {
    type Value = Value<'a, P::Value>;

    fn deserialize<D: Deserializer<'a>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'a, P: Part<'a>> Visitor<'a> for ValueSeed<'_, 'a, P> {
    type Value = Value<'a, P::Value>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(Value::Bool(value))
    }

    // serde_json hands out a number without sign, fraction and exponent
    // that fits into 64 bits as a u64, and any other number as an i64 or
    // an f64.
    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
        Ok(Value::Unsigned(value))
    }

    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
        Ok(Value::Other)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
        Ok(Value::Other)
    }

    fn visit_borrowed_str<E: de::Error>(self, value: &'a str) -> Result<Self::Value, E> {
        self.decoder.json.check_unescaped(value)?;
        Ok(Value::String(Cow::Borrowed(value)))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
        self.decoder.json.check_string(value)?;
        Ok(Value::String(Cow::Owned(value.to_owned())))
    }

    fn visit_seq<A: SeqAccess<'a>>(self, seq: A) -> Result<Self::Value, A::Error> {
        self.part.array(self.decoder, seq)
    }

    fn visit_map<A: MapAccess<'a>>(self, map: A) -> Result<Self::Value, A::Error> {
        self.part.object(self.decoder, map)
    }
}

impl<'a> RecordDecoder<'a> {
    /// The decoder of the record `text`, the one with the number
    /// `record_number`.
    fn new(text: &'a str, record_number: u64) -> RecordDecoder<'a> {
        RecordDecoder {
            text,
            json: Strict::default(),
            record_number,
            first_error: None,
            key_error: None,
            extensions: Vec::new(),
        }
    }

    /// What reads a value of the record with `part`.
    fn seed<P: Part<'a>>(&mut self, part: P) -> ValueSeed<'_, 'a, P> {
        ValueSeed { decoder: self, part }
    }

    /// Reads the whole record as an object with `part`. A record that is
    /// JSON but no object is an error too.
    fn object<P: Part<'a>>(&mut self, part: P) -> Result<P::Value, Error> {
        let text = self.text;
        let mut json = serde_json::Deserializer::from_str(text);
        let read = self
            .seed(part)
            .deserialize(&mut json)
            .and_then(|value| json.end().map(|()| value));
        let record_number = self.record_number;
        match read {
            Ok(Value::Part(object)) => Ok(object),
            Ok(_) => Err(
                Error::manifest(ManifestProblem::NotObject, "the record is not a JSON object".into())
                    .in_record(record_number),
            ),
            Err(e) => Err(Error::not_json(record_number, self.json.error(text, &e))),
        }
    }

    /// Reads the record `text`, the one with the number `record_number`, as
    /// far as a file object goes, and says what its media type makes it.
    fn read(text: &'a str, record_number: u64) -> Result<(MediaType, Candidate), Error> {
        let mut decoder = RecordDecoder::new(text, record_number);
        let (media_type, mut draft) = decoder.object(FileObjectRecord)?;
        // The object of every record has a mediaType, so the specification
        // defines keys for it, whatever the record holds. A key of that
        // object that is not printable ASCII, or that only differs from
        // mediaType by case, fails the record before its media type says
        // what it is.
        if let Some(e) = decoder.key_error {
            return Err(e.in_record(record_number));
        }
        // A file object and the root keep their extension fields. A trailer,
        // a signature object, whose record is read once more for it, and an
        // object of another media type pass them over as they pass over any
        // field they don't know. The value of one that is too deep fails the
        // record here: after an error of a key of the object of the record,
        // and before the first error in a field.
        if matches!(media_type, Some(MediaType::Absent | MediaType::Manifest)) {
            for (contents, name, value) in decoder.extension_fields()? {
                let object = &mut *draft.object;
                match contents {
                    None => {
                        object.add_extension(name, value);
                    }
                    // A contents object past MAX_CONTENTS is not kept: the
                    // record is refused for it.
                    Some(index) => {
                        if let Some(contents) = object.contents_object_mut(index) {
                            contents.add_extension(name, value);
                        }
                    }
                }
            }
        }
        let Some(media_type) = media_type else {
            return Err(Error::manifest(
                ManifestProblem::InvalidMediaType,
                "the object has a mediaType that is not a string".into(),
            )
            .in_record(record_number));
        };
        let candidate = Candidate {
            draft,
            record_number,
            first_error: decoder.first_error,
        };
        Ok((media_type, candidate))
    }

    /// Reads the first record of a manifest, which holds the root file
    /// object and says with its media type that this is a manifest.
    pub(crate) fn root(text: &'a str) -> Result<RootObject, Error> {
        let (media_type, candidate) = RecordDecoder::read(text, ROOT_RECORD)?;
        if media_type != MediaType::Manifest {
            return Err(Error::manifest(
                ManifestProblem::InvalidMediaType,
                "the first object of the manifest is not of the manifest media type".into(),
            )
            .in_record(ROOT_RECORD));
        }
        candidate.into_root_object()
    }

    /// Reads the record `text`, the one with the number `record_number`,
    /// which is not the first.
    pub(crate) fn record(text: &'a str, record_number: u64) -> Result<DecodedObject, Error> {
        let (media_type, candidate) = RecordDecoder::read(text, record_number)?;
        Ok(match media_type {
            MediaType::Trailer => DecodedObject::Trailer,
            MediaType::Signature => DecodedObject::Signature(SignatureObject::decode(text, record_number)?),
            MediaType::Other => DecodedObject::Other,
            MediaType::Absent | MediaType::Manifest => DecodedObject::File(candidate.into_file_object()),
        })
    }

    /// Reads the value of the member `key` through `members`, of an object
    /// that has no field of that name: as the value of an extension field
    /// where `key` has the form of an extension name, which is a field of the
    /// object of the record or of the contents object with the number
    /// `contents`, and passed over where it has not.
    fn other_member<A: MapAccess<'a>>(
        &mut self,
        members: &mut Members<A>,
        key: &str,
        contents: Option<usize>,
    ) -> Result<(), A::Error> {
        let Some(name) = ExtensionName::from_key(key) else {
            return members.skip(&mut self.json);
        };
        let value: &'a RawValue = members.value(PhantomData)?;
        let text = value.get();
        // serde_json read the text and nothing more. So it is held to the
        // rules a value that is passed over is held to, and to the room the
        // record has below the object, counted in its bytes as serde_json
        // counts it in the record. Its numbers are held to the range of a
        // double in the bytes as well, which serde_json does only without
        // arbitrary_precision. What is wrong first is what the record fails
        // with. Above a contents object are the record and its `contents`.
        let above = if contents.is_some() { 3 } else { 1 };
        let fault = extension::fault(text, strict::MAX_NESTING - above);
        let error = match (strict::read_json(text), fault) {
            (Err(e), Some(fault)) if fault.offset < e.offset => fault,
            (Err(e), _) => e,
            (Ok(()), Some(fault)) => fault,
            (Ok(()), None) => {
                self.extensions.push(RawExtension { contents, name, value });
                return Ok(());
            }
        };
        let error = self.in_record(text, error);
        Err(self.json.fail(error))
    }

    /// Where `part`, a part of the record, starts in the record.
    fn offset_of(&self, part: &str) -> usize {
        part.as_ptr().addr() - self.text.as_ptr().addr()
    }

    /// `error`, which is at a byte of `part`, a part of the record, at
    /// that byte of the record.
    fn in_record(&self, part: &str, error: ParseError) -> ParseError {
        ParseError {
            offset: self.offset_of(part) + error.offset,
            ..error
        }
    }

    /// The extension fields of the record, with their values, the number
    /// of the contents object of each that is a field of one, once the media
    /// type of the record says that they are the fields of the object it
    /// holds. A field that is null is not there. The value of an extension
    /// field has at most as many arrays and objects inside each other as
    /// [`ExtensionValue::parse`] takes, and one that has more makes the
    /// record no JSON as a manifest has it, at the first one too many, as
    /// serde_json says of a record that has more than it reads.
    fn extension_fields(&mut self) -> Result<Vec<(Option<usize>, ExtensionName, ExtensionValue)>, Error> {
        let mut fields = Vec::with_capacity(self.extensions.len());
        for RawExtension { contents, name, value } in std::mem::take(&mut self.extensions) {
            match ExtensionValue::from_checked(value.get()) {
                Ok(Some(checked)) => fields.push((contents, name, checked)),
                Ok(None) => {}
                Err(e) => return Err(Error::not_json(self.record_number, self.in_record(value.get(), e))),
            }
        }
        Ok(fields)
    }

    /// Notes the error `error` makes, unless an error was noted before.
    fn note(&mut self, error: impl FnOnce() -> Error) {
        if self.first_error.is_none() {
            self.first_error = Some(error());
        }
    }

    /// Notes the error `problem` in `field`, which `message` describes,
    /// unless an error was noted before.
    fn note_problem(&mut self, problem: ManifestProblem, field: Field, message: impl FnOnce() -> String) {
        self.note(|| Error::manifest(problem, message()).at(field));
    }

    /// The error of `key`, a key of an object of the record that only
    /// differs from `defined`, a key the specification defines for the
    /// object, by the case of ASCII letters, see
    /// [`FieldTable::find_ignoring_ascii_case`]. The error is about `field`.
    fn case_variant_error(&self, key: &str, defined: &str, field: Field) -> Error {
        let message = format!("key '{}' only differs from '{}' by case", key.escape_debug(), defined);
        Error::manifest(ManifestProblem::FieldCase, self.subject().says(message)).at(field)
    }

    /// Keeps the error of `key`, a key of an object of the record that only
    /// differs from the field `field` by the case of ASCII letters. The
    /// error counts where the record holds that object: in a file object
    /// once the media type says so, as the error of any field does, and in
    /// a signature object, whose record [`SignatureObject::decode`] reads
    /// again with the fields of a signature object. The object of every
    /// record has `mediaType`, so a key that only differs from it by case
    /// fails the record whatever it holds, see [`RecordDecoder::read`].
    fn refuse_case_variant(&mut self, field: Field, key: &str) {
        if field == Field::MediaType {
            if self.key_error.is_none() {
                self.key_error = Some(self.case_variant_error(key, field.as_str(), field));
            }
            return;
        }
        if self.first_error.is_none() {
            self.first_error = Some(self.case_variant_error(key, field.as_str(), field));
        }
    }

    /// Keeps the error of `key`, a key that is not printable ASCII in an
    /// object of the record that the specification defines keys for, see
    /// [`strict::is_printable_ascii`]: the object in the field `holder`, or
    /// the object of the record for None. A key of the object of the record
    /// fails the record whatever it holds, see [`RecordDecoder::read`]. The
    /// error of a key of an object in `holder` counts as the error of any
    /// field does, and is about `holder`.
    fn refuse_unprintable_key(&mut self, key: &str, holder: Option<Field>) {
        let message = format!("key '{}' is not printable ASCII", key.escape_debug());
        let error = Error::manifest(ManifestProblem::KeyNotPrintable, self.subject().says(message));
        let Some(field) = holder else {
            self.key_error.get_or_insert(error);
            return;
        };
        self.first_error.get_or_insert(error.at(field));
    }

    /// The value `checked` holds, or None after noting its error, unless an
    /// error was noted before.
    fn ok_or_note<T>(&mut self, checked: Result<T, Error>) -> Option<T> {
        checked
            .map_err(|e| {
                self.first_error.get_or_insert(e);
            })
            .ok()
    }

    /// The object the record is about, for a message. The first record
    /// holds the root file object.
    fn subject(&self) -> Subject<'static> {
        if self.record_number == ROOT_RECORD {
            return Subject::root(Some(ROOT_RECORD));
        }
        Subject::unnamed(self.record_number)
    }

    /// What the part made of `value`, which is none for null. A value of
    /// another type is the error `problem` in `field`, which `message`
    /// describes, and is noted.
    fn part<T>(
        &mut self,
        value: Value<'a, T>,
        problem: ManifestProblem,
        field: Field,
        message: impl FnOnce() -> String,
    ) -> Option<T> {
        match value {
            Value::Part(part) => Some(part),
            Value::Null => None,
            _ => {
                self.note_problem(problem, field, message);
                None
            }
        }
    }

    /// The string `value` is. Any other value is an error, which is noted.
    fn string<T>(&mut self, field: Field, value: Value<'a, T>) -> Option<Cow<'a, str>> {
        let Value::String(value) = value else {
            self.note_problem(ManifestProblem::WrongFieldType, field, || {
                format!("'{}' is not a string", field)
            });
            return None;
        };
        Some(value)
    }

    /// The boolean `value` is. Any other value is an error, which is noted.
    fn bool<T>(&mut self, field: Field, value: Value<'a, T>) -> Option<bool> {
        let Value::Bool(value) = value else {
            self.note_problem(ManifestProblem::WrongFieldType, field, || {
                format!("'{}' is not a boolean", field)
            });
            return None;
        };
        Some(value)
    }

    /// The unsigned integer of 64 bits `value` is: a number written as
    /// decimal digits without sign, fraction or exponent, as the
    /// specification has it. Any other value is an error, which is noted, a
    /// string of digits too.
    fn unsigned<T>(&mut self, field: Field, value: Value<'a, T>) -> Option<u64> {
        let Value::Unsigned(value) = value else {
            self.note_problem(ManifestProblem::WrongFieldType, field, || {
                format!("'{}' is not an unsigned integer", field)
            });
            return None;
        };
        Some(value)
    }

    /// The hash `value` is. Anything but the hex digits of one is an error,
    /// which is noted.
    fn sha256<T>(&mut self, field: Field, value: Value<'a, T>) -> Option<Sha256> {
        let text = self.string(field, value)?;
        let digest = text.parse().ok();
        if digest.is_none() {
            self.note_problem(ManifestProblem::WrongFieldType, field, || {
                format!("'{}' is not a SHA-256 hash", field)
            });
        }
        digest
    }

    /// The access mode `value` is, an unsigned integer like every other
    /// one.
    fn mode<T>(&mut self, field: Field, value: Value<'a, T>) -> Option<Mode> {
        let bits = self.unsigned(field, value)?;
        let mode = u32::try_from(bits).ok().and_then(|bits| Mode::new(bits).ok());
        if mode.is_none() {
            self.note_problem(ManifestProblem::FieldOutOfRange, field, || {
                format!("'{}' is out of range: {}", field, bits)
            });
        }
        mode
    }

    /// The user or group ID `value` is.
    fn id<T>(&mut self, field: Field, value: Value<'a, T>) -> Option<u32> {
        let id = self.unsigned(field, value)?;
        self.ok_or_note(FileObject::check_id(field, id, self.subject()))
    }

    /// The size, the time or the device number `value` is, which is any
    /// unsigned integer but the largest, see [`FileObject::check_number`].
    fn number<T>(&mut self, field: Field, value: Value<'a, T>) -> Option<u64> {
        let number = self.unsigned(field, value)?;
        self.ok_or_note(FileObject::check_number(field, number, self.subject()))
    }

    /// The name of a user or of a group `value` is.
    fn user_or_group_name<T>(&mut self, field: Field, value: Value<'a, T>) -> Option<String> {
        let name = self.string(field, value)?;
        let checked = FileObject::check_owner_name(field, &name, self.subject());
        self.ok_or_note(checked).map(|()| name.into_owned())
    }

    /// The UUID `value` is.
    fn uuid<T>(&mut self, field: Field, value: Value<'a, T>) -> Option<Uuid> {
        let text = self.string(field, value)?;
        let uuid = text.parse().ok();
        if uuid.is_none() {
            let subject = self.subject();
            self.note_problem(ManifestProblem::WrongFieldType, field, || {
                subject.says(format_args!("{} '{}' is not a UUID", field, text.escape_debug()))
            });
        }
        uuid
    }

    /// The GPT partition label `value` is.
    fn gpt_label<T>(&mut self, field: Field, value: Value<'a, T>) -> Option<String> {
        let label = self.string(field, value)?;
        let checked = GptPartition::check_label(&label, self.subject());
        self.ok_or_note(checked).map(|()| label.into_owned())
    }

    /// The FAT volume serial number `value` is, `1234-ABCD`.
    fn fat_serial<T>(&mut self, field: Field, value: Value<'a, T>) -> Option<FatSerial> {
        let text = self.string(field, value)?;
        let serial = text.parse().ok();
        if serial.is_none() {
            let subject = self.subject();
            self.note_problem(ManifestProblem::WrongFieldType, field, || {
                subject.says(format_args!(
                    "{} '{}' is not a FAT volume serial number",
                    field,
                    text.escape_debug()
                ))
            });
        }
        serial
    }

    /// The file system label `value` is.
    fn fs_label<T>(&mut self, field: Field, value: Value<'a, T>) -> Option<String> {
        let label = self.string(field, value)?;
        let checked = FileSystemIdentity::check_label(&label, self.subject());
        self.ok_or_note(checked).map(|()| label.into_owned())
    }

    /// The order `value`, the value of `order`, declares. A value the
    /// specification does not have declares no order, as it asks.
    fn order<T>(&mut self, field: Field, value: Value<'a, T>) -> Option<Order> {
        self.string(field, value).and_then(|value| Order::declared(&value))
    }

    /// What `value`, the value of `complete`, declares. A string the
    /// specification does not have declares the manifest incomplete, as it
    /// asks.
    fn complete<T>(&mut self, field: Field, value: Value<'a, T>) -> Option<Complete> {
        self.string(field, value).map(|value| Complete::declared(&value))
    }

    /// Takes `value`, which is not null, as the value of `field` into
    /// `draft`: one of the fields of a file object or of the root file
    /// object that hold no array and no object.
    fn file_field(&mut self, field: Field, value: Value<'a, Infallible>, draft: &mut Draft) {
        let object = &mut *draft.object;
        match field {
            Field::Name => {
                if let Some(name) = self.string(field, value) {
                    match Name::new(name.as_ref()) {
                        Ok(name) => draft.name = Some(name.to_owned()),
                        Err(reason) => {
                            let subject = self.subject();
                            self.note(|| {
                                let message = subject.says(reason);
                                Error::manifest(ManifestProblem::InvalidName, message)
                                    .at(field)
                                    .because(reason)
                            });
                            draft.invalid_name = Some(name.into_owned());
                        }
                    }
                }
            }
            Field::Type => {
                if let Some(name) = self.string(field, value) {
                    draft.inode_type = name.parse().ok();
                    if draft.inode_type.is_none() {
                        let subject = self.subject();
                        self.note_problem(ManifestProblem::UnknownType, field, || {
                            subject.says(format_args!("unknown inode type '{}'", name.escape_debug()))
                        });
                    }
                }
            }
            Field::Size => object.put_size(self.number(field, value)),
            Field::Mode => object.inode_mut().set_mode(self.mode(field, value)),
            Field::Uid => object.inode_mut().set_uid(self.id(field, value)),
            Field::Gid => object.inode_mut().set_gid(self.id(field, value)),
            Field::UserName => object.inode_mut().set_user_name(self.user_or_group_name(field, value)),
            Field::GroupName => object.inode_mut().set_group_name(self.user_or_group_name(field, value)),
            Field::Major => object.set_major(self.number(field, value)),
            Field::Minor => object.set_minor(self.number(field, value)),
            Field::MtimeNsec => object.inode_mut().set_mtime_nsec(self.number(field, value)),
            // The token 0 is that of a file with one name, which the object
            // holds as no token. The field is there all the same.
            Field::InodeToken => {
                let token = self.unsigned(field, value);
                draft.vacant.inode_token = token == Some(0);
                object.set_inode_token(token.and_then(NonZeroU64::new));
            }
            Field::GptLabel => draft.gpt().label = self.gpt_label(field, value),
            Field::GptUuid => draft.gpt().uuid = self.uuid(field, value),
            Field::GptTypeUuid => draft.gpt().type_uuid = self.uuid(field, value),
            Field::GptFlags => draft.gpt().flags = self.unsigned(field, value),
            Field::GptFlagNoAuto => draft.gpt().flag_no_auto = self.bool(field, value),
            Field::GptFlagGrowFileSystem => draft.gpt().flag_grow_file_system = self.bool(field, value),
            Field::ReadOnly => object.inode_mut().set_read_only(self.bool(field, value)),
            Field::FlagHidden | Field::FlagSystem | Field::FlagArchive => {
                if let (Some(flag), Some(set)) = (DosFlags::from_field(field), self.bool(field, value)) {
                    object.put_dos_flag(flag, Some(set));
                }
            }
            Field::FlagAppendOnly
            | Field::FlagImmutable
            | Field::FlagNoAtime
            | Field::FlagNoCow
            | Field::FlagNoDump => {
                if let (Some(flag), Some(set)) = (InodeFlags::from_field(field), self.bool(field, value)) {
                    object.inode_mut().put_flag(flag, Some(set));
                }
            }
            Field::FatSerial => {
                draft.root_only_field.get_or_insert(field);
                draft.file_system.fat_serial = self.fat_serial(field, value);
            }
            Field::FsUuid => {
                draft.root_only_field.get_or_insert(field);
                draft.file_system.uuid = self.uuid(field, value);
            }
            Field::FsLabel => {
                draft.root_only_field.get_or_insert(field);
                draft.file_system.label = self.fs_label(field, value);
            }
            Field::GptDiskUuid => {
                draft.root_only_field.get_or_insert(field);
                draft.gpt_disk_uuid = self.uuid(field, value);
            }
            Field::Order => {
                draft.root_only_field.get_or_insert(field);
                draft.order = self.order(field, value);
            }
            Field::Complete => {
                draft.root_only_field.get_or_insert(field);
                draft.complete = self.complete(field, value);
            }
            Field::Sha256 => object.put_sha256(self.sha256(field, value)),
            Field::ValidSinceUsec => {
                object.validity_window_mut().valid_since_usec = self.unsigned(field, value).unwrap_or_default();
            }
            Field::ValidUntilUsec => object.validity_window_mut().valid_until_usec = self.number(field, value),
            // A value the specification does not have yet is good.
            Field::Validity => {
                let validity = self.string(field, value);
                if validity.is_some_and(|validity| validity == Validity::Revoked.as_str()) {
                    object.validity_window_mut().validity = Validity::Revoked;
                }
            }
            _ => {}
        }
    }
}

/// The part of a member that is to be a string, a number or a boolean: it
/// reads no array and no object.
struct Scalar;

impl Part<'_> for Scalar {
    type Value = Infallible;
}

/// The record as a file object or as the root file object: the draft of
/// the object, and the media type the record gives. None is a media type
/// that is not a string.
struct FileObjectRecord;

impl<'a> Part<'a> for FileObjectRecord {
    type Value = (Option<MediaType>, Draft);

    fn object<A: MapAccess<'a>>(self, decoder: &mut RecordDecoder<'a>, map: A) -> Parsed<'a, Self::Value, A::Error> {
        let subject = decoder.subject();
        let mut media_type = Some(MediaType::Absent);
        let mut draft = Draft::new();
        let mut members = Members::new(map, &FieldTable::FILE_OBJECT, &mut decoder.json);
        while let Some(key) = members.next_key(&mut decoder.json)? {
            let field = match key {
                Key::Field(field) => field,
                Key::NotPrintable(key) => {
                    decoder.refuse_unprintable_key(&key, None);
                    members.skip(&mut decoder.json)?;
                    continue;
                }
                Key::CaseVariant(field, key) => {
                    decoder.refuse_case_variant(field, &key);
                    members.skip(&mut decoder.json)?;
                    continue;
                }
                Key::Other(key) => {
                    decoder.other_member(&mut members, &key, None)?;
                    continue;
                }
            };
            // A field that is null is a field that is not there. The fields
            // that hold an array or an object are read with their parts.
            match field {
                Field::ExtendedAttributes => {
                    let value = members.value(decoder.seed(XattrNamespaces))?;
                    let user = decoder.part(value, ManifestProblem::InvalidExtendedAttributes, field, || {
                        subject.says("'extendedAttributes' is not an object")
                    });
                    draft.object.inode_mut().set_user_xattrs(user.flatten());
                }
                Field::Contents => {
                    let value = members.value(decoder.seed(ContentsList))?;
                    let contents = decoder.part(value, ManifestProblem::WrongFieldType, field, || {
                        format!("'{}' is not an array", field)
                    });
                    // An empty array holds no contents object, and the field
                    // is there all the same.
                    draft.vacant.contents = contents.as_ref().is_some_and(Vec::is_empty);
                    draft.object.put_contents(contents.unwrap_or_default());
                }
                Field::Features => {
                    let value = members.value(decoder.seed(FeatureNames))?;
                    if !matches!(value, Value::Null) {
                        draft.root_only_field.get_or_insert(field);
                    }
                    draft.features = decoder.part(value, ManifestProblem::WrongFieldType, field, || {
                        subject.says(format_args!("'{}' is not an array of strings", field))
                    });
                }
                _ => match members.value(decoder.seed(Scalar))? {
                    Value::Null => {}
                    value if field == Field::MediaType => media_type = MediaType::from_value(value),
                    value => decoder.file_field(field, value, &mut draft),
                },
            }
        }
        Ok(Value::Part((media_type, draft)))
    }
}

/// `features`: the names of the features the manifest records, strings
/// and none of them twice. Names the specification does not have are
/// passed over, as it asks.
struct FeatureNames;

impl<'a> Part<'a> for FeatureNames {
    type Value = Features;

    fn array<A: SeqAccess<'a>>(self, decoder: &mut RecordDecoder<'a>, mut seq: A) -> Parsed<'a, Self::Value, A::Error> {
        let field = Field::Features;
        let subject = decoder.subject();
        let mut features = Features::NONE;
        let mut names = HashSet::new();
        while let Some(value) = seq.next_element_seed(decoder.seed(Scalar))? {
            let Value::String(name) = value else {
                decoder.note_problem(ManifestProblem::WrongFieldType, field, || {
                    subject.says(format_args!("'{}' is not an array of strings", field))
                });
                continue;
            };
            if let Some(feature) = Features::listed(&name) {
                features |= feature;
            }
            if names.contains(&name) {
                decoder.note_problem(ManifestProblem::FieldOutOfRange, field, || {
                    subject.says(format_args!("'{}' lists '{}' twice", field, name.escape_debug()))
                });
            }
            names.insert(name);
        }
        Ok(Value::Part(features))
    }
}

/// `extendedAttributes`: namespaces that map the names of extended
/// attributes to their values. Only the `user` namespace is defined, and
/// what the part makes of it. Others are passed over, as systemd passes
/// over them, except one that is not printable ASCII or that only differs
/// from `user` by case, which the specification forbids.
struct XattrNamespaces;

impl<'a> Part<'a> for XattrNamespaces {
    type Value = Option<BTreeMap<String, Vec<u8>>>;

    fn object<A: MapAccess<'a>>(self, decoder: &mut RecordDecoder<'a>, map: A) -> Parsed<'a, Self::Value, A::Error> {
        let field = Field::ExtendedAttributes;
        let subject = decoder.subject();
        let mut user = None;
        let mut members = Members::new(map, &FieldTable::NONE, &mut decoder.json);
        while let Some(namespace) = members.next_name(&mut decoder.json)? {
            if namespace != USER_NAMESPACE {
                // The specification defines the key user here, so a
                // namespace that is not printable ASCII, or that only differs
                // from user by case, is refused.
                if !strict::is_printable_ascii(&namespace) {
                    decoder.refuse_unprintable_key(&namespace, Some(field));
                } else if namespace.eq_ignore_ascii_case(USER_NAMESPACE) {
                    let error = decoder.case_variant_error(&namespace, USER_NAMESPACE, field);
                    decoder.first_error.get_or_insert(error);
                }
                members.skip(&mut decoder.json)?;
                continue;
            }
            // A namespace that is null says nothing about its attributes.
            let value = members.value(decoder.seed(UserXattrs))?;
            user = decoder.part(value, ManifestProblem::InvalidExtendedAttributes, field, || {
                subject.says(format_args!(
                    "extended attribute namespace '{}' is not an object",
                    namespace
                ))
            });
        }
        Ok(Value::Part(user))
    }
}

/// The extended attributes of the `user` namespace: their names and
/// their values.
struct UserXattrs;

impl<'a> Part<'a> for UserXattrs {
    type Value = BTreeMap<String, Vec<u8>>;

    fn object<A: MapAccess<'a>>(self, decoder: &mut RecordDecoder<'a>, map: A) -> Parsed<'a, Self::Value, A::Error> {
        let field = Field::ExtendedAttributes;
        let subject = decoder.subject();
        let mut attributes = BTreeMap::new();
        let mut members = Members::new(map, &FieldTable::NONE, &mut decoder.json);
        while let Some(name) = members.next_name(&mut decoder.json)? {
            // The value is read before the name is checked. So an error of a
            // key of the value, such as one that only differs from text by
            // case, comes before an error of the name.
            let value = members.value(decoder.seed(XattrValue))?;
            // An attribute that is null is not there.
            if matches!(value, Value::Null)
                || decoder
                    .ok_or_note(FileObject::check_xattr_name(&name, subject))
                    .is_none()
            {
                continue;
            }
            let Some((text, base64)) = decoder.part(value, ManifestProblem::InvalidExtendedAttributes, field, || {
                subject.says(format_args!(
                    "value of extended attribute '{}' is not an object",
                    name.escape_debug()
                ))
            }) else {
                continue;
            };
            let value = match (text, base64) {
                (StringMember::String(text), StringMember::Absent) => Some(text.into_owned().into_bytes()),
                (StringMember::NotString, StringMember::Absent) => {
                    decoder.note_problem(ManifestProblem::WrongFieldType, Field::Text, || {
                        format!("'{}' is not a string", Field::Text)
                    });
                    None
                }
                (StringMember::Absent, StringMember::String(base64)) => {
                    let value = Base64::decode(&base64);
                    if value.is_none() {
                        decoder.note_problem(ManifestProblem::InvalidExtendedAttributes, field, || {
                            subject.says(format_args!(
                                "extended attribute '{}' is not valid Base64",
                                name.escape_debug()
                            ))
                        });
                    }
                    value
                }
                (StringMember::Absent, StringMember::NotString) => {
                    decoder.note_problem(ManifestProblem::WrongFieldType, Field::Base64, || {
                        format!("'{}' is not a string", Field::Base64)
                    });
                    None
                }
                _ => {
                    decoder.note_problem(ManifestProblem::InvalidExtendedAttributes, field, || {
                        subject.says(format_args!(
                            "extended attribute '{}' needs exactly one of 'text' and 'base64'",
                            name.escape_debug()
                        ))
                    });
                    None
                }
            };
            if let Some(value) = value {
                attributes.insert(name.into_owned(), value);
            }
        }
        Ok(Value::Part(attributes))
    }
}

/// The value of an extended attribute, an object that is to have exactly
/// one of `text` and `base64`: the two as they were found.
struct XattrValue;

impl<'a> Part<'a> for XattrValue {
    type Value = (StringMember<'a>, StringMember<'a>);

    fn object<A: MapAccess<'a>>(self, decoder: &mut RecordDecoder<'a>, map: A) -> Parsed<'a, Self::Value, A::Error> {
        let (mut text, mut base64) = (StringMember::Absent, StringMember::Absent);
        let mut members = Members::new(map, &FieldTable::XATTR_VALUE, &mut decoder.json);
        while let Some(key) = members.next_key(&mut decoder.json)? {
            match key {
                Key::Field(Field::Text) => text = members.value(decoder.seed(Scalar))?.into(),
                Key::Field(Field::Base64) => base64 = members.value(decoder.seed(Scalar))?.into(),
                Key::NotPrintable(key) => {
                    decoder.refuse_unprintable_key(&key, Some(Field::ExtendedAttributes));
                    members.skip(&mut decoder.json)?;
                }
                Key::CaseVariant(field, key) => {
                    decoder.refuse_case_variant(field, &key);
                    members.skip(&mut decoder.json)?;
                }
                _ => members.skip(&mut decoder.json)?,
            }
        }
        Ok(Value::Part((text, base64)))
    }
}

/// `contents`: the contents objects of a file object.
struct ContentsList;

impl<'a> Part<'a> for ContentsList {
    type Value = Vec<ContentsObject>;

    fn array<A: SeqAccess<'a>>(self, decoder: &mut RecordDecoder<'a>, mut seq: A) -> Parsed<'a, Self::Value, A::Error> {
        let subject = decoder.subject();
        let mut list = Vec::new();
        let error_before = decoder.first_error.is_some();
        let mut count = 0usize;
        while let Some(value) = seq.next_element_seed(decoder.seed(ContentsElement(count)))? {
            let contents = match value {
                Value::Part(contents) => contents,
                _ => {
                    decoder.note_problem(ManifestProblem::InvalidContents, Field::Contents, || {
                        subject.says("contents entry is not an object")
                    });
                    ContentsObject::default()
                }
            };
            count += 1;
            if count <= MAX_CONTENTS {
                list.push(contents);
            }
        }
        // Too many of them is what is wrong with the field, whatever is
        // wrong with one of them.
        if count > MAX_CONTENTS && !error_before {
            decoder.first_error = Some(Error::too_many_contents(subject));
        }
        Ok(Value::Part(list))
    }
}

/// A contents object, the one with the number it holds, counting from 0.
struct ContentsElement(usize);

impl<'a> Part<'a> for ContentsElement {
    type Value = ContentsObject;

    fn object<A: MapAccess<'a>>(self, decoder: &mut RecordDecoder<'a>, map: A) -> Parsed<'a, Self::Value, A::Error> {
        let subject = decoder.subject();
        let mut contents = ContentsObject::default();
        // How many of file, url and literal the object has.
        let mut places = 0;
        // Whether it has httpHeaders, which may hold no header field.
        let mut headers = false;
        let mut members = Members::new(map, &FieldTable::CONTENTS_OBJECT, &mut decoder.json);
        while let Some(key) = members.next_key(&mut decoder.json)? {
            let field = match key {
                Key::Field(field) => field,
                Key::NotPrintable(key) => {
                    decoder.refuse_unprintable_key(&key, Some(Field::Contents));
                    members.skip(&mut decoder.json)?;
                    continue;
                }
                Key::CaseVariant(field, key) => {
                    decoder.refuse_case_variant(field, &key);
                    members.skip(&mut decoder.json)?;
                    continue;
                }
                Key::Other(key) => {
                    decoder.other_member(&mut members, &key, Some(self.0))?;
                    continue;
                }
            };
            // A field that is null is a field that is not there.
            if field == Field::HttpHeaders {
                let value = members.value(decoder.seed(HeaderFields))?;
                let fields = decoder.part(value, ManifestProblem::InvalidContents, field, || {
                    subject.says(format_args!("'{}' is not an object", field))
                });
                headers = fields.is_some();
                contents.http_headers = fields.unwrap_or_default().into();
                continue;
            }
            let value = members.value(decoder.seed(Scalar))?;
            if matches!(value, Value::Null) {
                continue;
            }
            match field {
                Field::File => {
                    if let Some(file) = decoder.string(field, value) {
                        let path = FilePath::new(file.as_ref())
                            .map_err(|reason| Error::invalid_file_reference(subject, reason, &file));
                        if let Some(path) = decoder.ok_or_note(path) {
                            contents.location = ContentsLocation::File(path.to_owned());
                            places += 1;
                        }
                    }
                }
                Field::Url => {
                    if let Some(url) = decoder.string(field, value) {
                        if decoder.ok_or_note(ContentsObject::check_url(&url, subject)).is_some() {
                            contents.location = ContentsLocation::Url(url.into_owned());
                            places += 1;
                        }
                    }
                }
                Field::Literal => {
                    if let Some(literal) = decoder.string(field, value) {
                        match Base64::decode(&literal) {
                            Some(literal) => {
                                contents.location = ContentsLocation::Literal(literal);
                                places += 1;
                            }
                            None => decoder.note_problem(ManifestProblem::InvalidContents, field, || {
                                subject.says("literal contents are not Base64")
                            }),
                        }
                    }
                }
                Field::Encoding => {
                    if let Some(encoding) = decoder.string(field, value) {
                        let encoding = encoding.to_ascii_lowercase();
                        if decoder
                            .ok_or_note(ContentsObject::check_encoding(&encoding, subject))
                            .is_some()
                        {
                            contents.encoding = Some(encoding);
                        }
                    }
                }
                Field::EncodedSize => contents.encoded_size = decoder.number(field, value),
                Field::EncodedSha256 => contents.encoded_sha256 = decoder.sha256(field, value),
                Field::OriginalSize => contents.original_size = decoder.number(field, value),
                Field::OriginalSha256 => contents.original_sha256 = decoder.sha256(field, value),
                Field::Offset => contents.offset = decoder.unsigned(field, value).unwrap_or_default(),
                _ => {}
            }
        }
        // What is wrong with the contents object as a whole counts unless an
        // error was noted before.
        if decoder.first_error.is_none() {
            let checked = if places > 1 {
                Err(Error::manifest(
                    ManifestProblem::InvalidContents,
                    subject.says("only one of file, url and literal may be set"),
                ))
            } else if headers && contents.url().is_none() {
                // Without a header field they are there all the same.
                Err(ContentsObject::headers_without_url(subject))
            } else {
                contents.check_consistency(subject)
            };
            match checked {
                Ok(data) => contents.fill_in(data),
                Err(e) => decoder.first_error = Some(e),
            }
        }
        Ok(Value::Part(contents))
    }
}

/// `httpHeaders`: an object that maps the names of HTTP header fields to
/// their values, see [`ContentsObject::check_headers`].
struct HeaderFields;

impl<'a> Part<'a> for HeaderFields {
    type Value = Vec<(String, WipedString)>;

    fn object<A: MapAccess<'a>>(self, decoder: &mut RecordDecoder<'a>, map: A) -> Parsed<'a, Self::Value, A::Error> {
        let field = Field::HttpHeaders;
        let subject = decoder.subject();
        let mut headers = Vec::new();
        let mut members = Members::new(map, &FieldTable::NONE, &mut decoder.json);
        while let Some(name) = members.next_name(&mut decoder.json)? {
            match members.value(decoder.seed(Scalar))? {
                // A header field that is null is not there.
                Value::Null => {}
                Value::String(value) => headers.push((name.into_owned(), WipedString::from(value.into_owned()))),
                _ => decoder.note_problem(ManifestProblem::InvalidContents, field, || {
                    subject.says(format_args!(
                        "the value of HTTP header field '{}' is not a string",
                        name.escape_debug()
                    ))
                }),
            }
        }
        decoder.ok_or_note(ContentsObject::check_headers(&headers, subject));
        Ok(Value::Part(headers))
    }
}

/// The record as a signature object: its `mechanism`, `key` and `data`
/// as they were found.
struct SignatureRecord;

/// The members of a signature object, as they were found.
struct SignatureMembers<'a> {
    mechanism: StringMember<'a>,
    key: StringMember<'a>,
    data: StringMember<'a>,
}

impl<'a> Part<'a> for SignatureRecord {
    type Value = SignatureMembers<'a>;

    fn object<A: MapAccess<'a>>(self, decoder: &mut RecordDecoder<'a>, map: A) -> Parsed<'a, Self::Value, A::Error> {
        let mut signature = SignatureMembers {
            mechanism: StringMember::Absent,
            key: StringMember::Absent,
            data: StringMember::Absent,
        };
        let mut members = Members::new(map, &FieldTable::SIGNATURE_OBJECT, &mut decoder.json);
        while let Some(key) = members.next_key(&mut decoder.json)? {
            let found = match key {
                Key::Field(Field::Mechanism) => &mut signature.mechanism,
                Key::Field(Field::Key) => &mut signature.key,
                Key::Field(Field::Data) => &mut signature.data,
                Key::NotPrintable(key) => {
                    decoder.refuse_unprintable_key(&key, None);
                    members.skip(&mut decoder.json)?;
                    continue;
                }
                Key::CaseVariant(field, key) => {
                    decoder.refuse_case_variant(field, &key);
                    members.skip(&mut decoder.json)?;
                    continue;
                }
                Key::Other(key) => {
                    decoder.other_member(&mut members, &key, None)?;
                    continue;
                }
                Key::Field(_) => {
                    members.skip(&mut decoder.json)?;
                    continue;
                }
            };
            *found = members.value(decoder.seed(Scalar))?.into();
        }
        Ok(Value::Part(signature))
    }
}

impl SignatureObject {
    /// Reads the signature object the record `text` holds, the one with the
    /// number `record_number`, which is known to be a JSON object. The
    /// signature is not verified, but a manifest whose signature objects
    /// are malformed is refused like systemd refuses it.
    fn decode(text: &str, record_number: u64) -> Result<SignatureObject, Error> {
        let mut decoder = RecordDecoder::new(text, record_number);
        let members = decoder.object(SignatureRecord)?;
        // The record is a signature object, so what is wrong with a key of
        // it counts. That comes before a value of an extension field that is
        // too deep, and before what is wrong with mechanism, key and data,
        // wherever they are in the record.
        if let Some(e) = decoder.key_error.take().or(decoder.first_error.take()) {
            return Err(e.in_record(record_number));
        }
        let extensions = decoder.extension_fields()?;
        let mut signature = members.into_signature().map_err(|e| e.in_record(record_number))?;
        for (_, name, value) in extensions {
            signature.add_extension(name, value);
        }
        Ok(signature)
    }
}

impl SignatureMembers<'_> {
    /// The signature object that has these members.
    fn into_signature(self) -> Result<SignatureObject, Error> {
        let not_a_string = |field: Field| {
            Error::manifest(ManifestProblem::WrongFieldType, format!("'{}' is not a string", field)).at(field)
        };
        let StringMember::String(mechanism) = self.mechanism else {
            return Err(Error::manifest(
                ManifestProblem::InvalidSignature,
                "the signature object has no 'mechanism' string".into(),
            )
            .at(Field::Mechanism));
        };
        let key = match self.key {
            StringMember::Absent => None,
            StringMember::NotString => return Err(not_a_string(Field::Key)),
            StringMember::String(key) => match Hex::decode(&key) {
                Some(key) => Some(key),
                None => {
                    return Err(Error::manifest(
                        ManifestProblem::InvalidSignature,
                        "'key' of the signature object is not hex".into(),
                    )
                    .at(Field::Key));
                }
            },
        };
        let data = match self.data {
            StringMember::Absent => None,
            StringMember::NotString => return Err(not_a_string(Field::Data)),
            StringMember::String(data) => match Base64::decode(&data) {
                Some(data) => Some(data),
                None => {
                    return Err(Error::manifest(
                        ManifestProblem::InvalidSignature,
                        "'data' of the signature object is not Base64".into(),
                    )
                    .at(Field::Data));
                }
            },
        };
        let mut signature = SignatureObject::new(mechanism);
        signature.key = key;
        signature.data = data;
        Ok(signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorKind;
    use crate::extension::MAX_DEPTH;
    use crate::testing::{
        equivalent_values, read_whole, sequence, unordered_root, EMPTY, HELLO, MAX_NESTING, ROOT, SIGNATURE, TRAILER,
        WORLD,
    };
    use crate::{FilePathBuf, NameProblem};

    /// The file object of `record`, the record after the root file object.
    fn object(record: &str) -> FileObject {
        match RecordDecoder::record(record, ROOT_RECORD + 1) {
            Ok(DecodedObject::File(Ok((object, _)))) => *object,
            Ok(DecodedObject::File(Err(e))) | Err(e) => panic!("{}: {}", record, e),
            Ok(_) => panic!("{}: not a file object", record),
        }
    }

    /// What is wrong with `record`, the record after the root file object.
    fn refused(record: &str) -> Error {
        match RecordDecoder::record(record, ROOT_RECORD + 1) {
            Ok(DecodedObject::File(Err(e))) | Err(e) => e,
            Ok(_) => panic!("{} was taken", record),
        }
    }

    #[test]
    fn reads_every_field() {
        let o = object(&format!(
            concat!(
                r#"{{"name":"dir/file","type":"reg","size":5,"mode":420,"uid":1000,"gid":100,"#,
                r#""userName":"Domain Users","groupName":"users","mTimeNSec":1700000000000000005,"#,
                r#""inodeToken":7,"extendedAttributes":{{"user":{{"b":{{"base64":"AP8="}},"a":{{"text":"x"}}}}}},"#,
                r#""gptLabel":"root","gptUuid":"4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709","#,
                r#""gptTypeUuid":"urn:uuid:4f68bce3e8cd4db196e7fbcaf984b709","gptFlags":9223372036854775808,"#,
                r#""gptFlagNoAuto":true,"gptFlagGrowFileSystem":false,"readOnly":false,"sha256":"{}","#,
                r#""contents":[{{"url":"https://example.com/x"}},{{"file":"blob","offset":2,"originalSize":7,"#,
                r#""originalSha256":"{}"}}],"validSinceUSec":10,"validUntilUSec":20,"validity":"revoked","#,
                r#""xVendorField":{{"anything":[1,2,3]}}}}"#
            ),
            HELLO, WORLD
        ));
        assert_eq!(o.name(), "dir/file");
        assert_eq!(o.inode_type(), InodeType::Regular);
        assert_eq!(o.size(), Some(5));
        assert_eq!(o.inode().mode(), Some(Mode::new(0o644).unwrap()));
        assert_eq!((o.inode().uid(), o.inode().gid()), (Some(1000), Some(100)));
        assert_eq!(o.inode().user_name(), Some("Domain Users"));
        assert_eq!(o.inode().group_name(), Some("users"));
        assert_eq!((o.major(), o.minor()), (None, None));
        assert_eq!(o.inode().mtime_nsec(), Some(1_700_000_000_000_000_005));
        assert_eq!(o.inode_token(), NonZeroU64::new(7));
        let attributes = o.inode().user_xattr_map().unwrap();
        let listed: Vec<(&str, &[u8])> = attributes.iter().map(|(k, v)| (k.as_str(), &v[..])).collect();
        assert_eq!(listed, [("a", &b"x"[..]), ("b", &[0, 0xff])]);
        let gpt = o.gpt().unwrap();
        let uuid: Uuid = "4f68bce3-e8cd-4db1-96e7-fbcaf984b709".parse().unwrap();
        assert_eq!(gpt.label.as_deref(), Some("root"));
        assert_eq!((gpt.uuid, gpt.type_uuid), (Some(uuid), Some(uuid)));
        assert_eq!(gpt.flags, Some(GptPartition::FLAG_NO_AUTO));
        assert_eq!((gpt.flag_no_auto, gpt.flag_grow_file_system), (Some(true), Some(false)));
        assert_eq!(o.inode().read_only(), Some(false));
        assert_eq!(o.sha256(), HELLO.parse().ok());
        assert_eq!(o.contents().len(), 2);
        assert_eq!(o.contents()[0].url(), Some("https://example.com/x"));
        assert_eq!(o.contents()[1].file().map(FilePath::as_str), Some("blob"));
        assert_eq!((o.contents()[1].offset, o.contents()[1].original_size), (2, Some(7)));
        assert_eq!(o.contents()[1].original_sha256, WORLD.parse().ok());
        assert_eq!(
            (
                o.validity_window().valid_since_usec,
                o.validity_window().valid_until_usec
            ),
            (10, Some(20))
        );
        assert_eq!(o.validity_window().validity, Validity::Revoked);
        let extensions: Vec<(&str, &str)> = o.extensions().map(|(n, v)| (n.as_str(), v.as_str())).collect();
        assert_eq!(extensions, [("xVendorField", r#"{"anything":[1,2,3]}"#)]);

        // The fields of the other inode types.
        let o = object(r#"{"name":"null","type":"chr","major":1,"minor":3,"mode":438}"#);
        assert_eq!(
            (o.inode_type(), o.major(), o.minor()),
            (InodeType::CharDevice, Some(1), Some(3))
        );
        let o = object(r#"{"name":"sda","type":"blk","major":18446744073709551614}"#);
        assert_eq!(
            (o.inode_type(), o.major(), o.minor()),
            (InodeType::BlockDevice, Some(u64::MAX - 1), None)
        );
        let o = object(r#"{"contents":[{"literal":"YS50eHQ="}],"name":"link","size":5,"type":"lnk"}"#);
        assert_eq!(o.inode_type(), InodeType::Symlink);
        assert_eq!(o.contents()[0].literal(), Some(&b"a.txt"[..]));
        for (name, inode_type) in [
            ("fifo", InodeType::Fifo),
            ("sock", InodeType::Socket),
            ("dir", InodeType::Directory),
        ] {
            assert_eq!(
                object(&format!(r#"{{"name":"x","type":"{}"}}"#, name)).inode_type(),
                inode_type
            );
        }

        // The root file object: a directory, and the one object that can
        // have a disk UUID.
        let root = RecordDecoder::root(concat!(
            r#"{"extendedAttributes":{"user":{}},"gid":1000,"mTimeNSec":1699999000000000000,"#,
            r#""mediaType":"application/vnd.uapi.16.manifest","mode":509,"uid":1000,"readOnly":false,"#,
            r#""gptDiskUuid":"4f68bce3-e8cd-4db1-96e7-fbcaf984b709","validUntilUSec":20}"#
        ))
        .unwrap();
        assert_eq!(
            root.stated_features(),
            Features::USER_XATTR
                | Features::GID
                | Features::MTIME
                | Features::MODE
                | Features::UID
                | Features::READ_ONLY
                | Features::GPT_DISK_UUID
        );
        assert_eq!(root.inode.user_xattr_map().map(BTreeMap::len), Some(0));
        assert_eq!(
            (root.inode.uid(), root.inode.gid(), root.inode.mode()),
            (Some(1000), Some(1000), Some(Mode::new(0o775).unwrap()))
        );
        assert_eq!(root.inode.read_only(), Some(false));
        assert_eq!(root.gpt_disk_uuid, Some(uuid));
        assert_eq!(root.validity_window.valid_until_usec, Some(20));
        // Saying that it has no name or that it is a directory says
        // nothing.
        let root = r#"{"mediaType":"application/vnd.uapi.16.manifest","type":"dir","name":null}"#;
        assert_eq!(RecordDecoder::root(root).unwrap(), unordered_root());
    }

    /// The root file object has none of the fields only the other file
    /// objects have, whatever they hold. Those of a sub-manifest in its
    /// directory, size, contents and hash, are the fields of the object of
    /// that directory in the manifest above.
    #[test]
    fn what_the_root_cannot_have() {
        let root = |field: &str| format!(r#"{{"mediaType":"application/vnd.uapi.16.manifest",{}}}"#, field);
        let sha256 = format!(r#""sha256":"{}""#, EMPTY);
        for (member, field) in [
            (r#""size":5"#, Field::Size),
            (r#""size":0"#, Field::Size),
            (sha256.as_str(), Field::Sha256),
            (r#""contents":[{"file":"sub"}]"#, Field::Contents),
            (r#""contents":[]"#, Field::Contents),
            (r#""inodeToken":3"#, Field::InodeToken),
            (r#""inodeToken":0"#, Field::InodeToken),
            (r#""major":1"#, Field::Major),
            (r#""minor":1"#, Field::Minor),
            (r#""gptLabel":"l""#, Field::GptLabel),
            (r#""gptUuid":"4f68bce3-e8cd-4db1-96e7-fbcaf984b709""#, Field::GptUuid),
            (
                r#""gptTypeUuid":"4f68bce3-e8cd-4db1-96e7-fbcaf984b709""#,
                Field::GptTypeUuid,
            ),
            (r#""gptFlags":0"#, Field::GptFlags),
            (r#""gptFlagNoAuto":false"#, Field::GptFlagNoAuto),
            (r#""gptFlagGrowFileSystem":true"#, Field::GptFlagGrowFileSystem),
            (r#""flagHidden":false"#, Field::FlagHidden),
            (r#""flagSystem":true"#, Field::FlagSystem),
            (r#""flagArchive":true"#, Field::FlagArchive),
            // The first of them is named.
            (r#""flagHidden":true,"size":1"#, Field::Size),
        ] {
            let e = RecordDecoder::root(&root(member)).unwrap_err();
            assert_eq!(
                (e.kind(), e.record_number(), e.name(), e.field()),
                (
                    ErrorKind::Manifest(ManifestProblem::FieldNotPermitted),
                    Some(ROOT_RECORD),
                    Some(""),
                    Some(field)
                ),
                "{}",
                member
            );
            assert_eq!(
                e.to_string(),
                format!(
                    "manifest record 0: '{}' is not permitted on the root file object",
                    field
                )
            );
        }
        // Null is no value.
        let nulls = root(r#""contents":null,"size":null,"inodeToken":null,"flagHidden":null,"gptLabel":null"#);
        assert_eq!(RecordDecoder::root(&nulls).unwrap(), unordered_root());
        // A name and a type that is not a directory have errors of their
        // own, and readOnly has to agree with mode on the root too.
        for (member, problem) in [
            (r#""name":"x""#, ManifestProblem::RootHasName),
            (r#""type":"reg""#, ManifestProblem::RootNotDirectory),
            (r#""mode":420,"readOnly":true"#, ManifestProblem::Contradiction),
        ] {
            let e = RecordDecoder::root(&root(member)).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Manifest(problem), "{}", member);
        }
    }

    #[test]
    fn what_a_field_can_look_like() {
        // An object says as little as its name.
        let o = object(r#"{"name":"x"}"#);
        assert_eq!(o, FileObject::new(NameBuf::new("x").unwrap()));
        // A field that is null is not there, an extension field too.
        // Other fields this crate does not know are passed over, whatever
        // they hold.
        let nulls = concat!(
            r#"{"name":"x","type":null,"size":null,"mode":null,"uid":null,"userName":null,"major":null,"#,
            r#""mTimeNSec":null,"inodeToken":null,"extendedAttributes":null,"gptLabel":null,"gptFlags":null,"#,
            r#""gptDiskUuid":null,"readOnly":null,"contents":null,"sha256":null,"validSinceUSec":null,"#,
            r#""validUntilUSec":null,"validity":null,"xUnknown":null,"flag_hidden":"x","other":{"a":[{}]}}"#
        );
        assert_eq!(object(nulls), o);
        assert_eq!(
            object(r#"{"name":"x","mediaType":"application/vnd.uapi.16.manifest"}"#),
            o
        );
        assert_eq!(object(r#"{"name":"x","mediaType":null}"#), o);
        // Also large numbers and nesting. What JSON takes nowhere else in
        // a record it does not take in such a field either: a number too
        // large for a double, and more arrays and objects inside each other
        // than serde_json reads, the object of the record among them.
        // 1.7976931348623158e308 rounds to the largest double, and only
        // float_roundtrip reads it as that.
        let largest = "1.7976931348623158e308";
        let deep = |depth: usize| format!("{}1{}", r#"[{"a":"#.repeat(depth), "}]".repeat(depth));
        let nested = |depth: usize| format!("{}1{}", "[".repeat(depth), "]".repeat(depth));
        for value in [
            "1e300",
            "-1e300",
            &"9".repeat(300),
            largest,
            &deep(50),
            &nested(MAX_NESTING - 1),
        ] {
            assert_eq!(object(&format!(r#"{{"name":"x","unknown":{}}}"#, value)), o);
        }
        for value in ["1e400", "-1e400", &"9".repeat(400), &deep(500), &nested(MAX_NESTING)] {
            let e = refused(&format!(r#"{{"name":"x","unknown":{}}}"#, value));
            assert_eq!(e.kind(), ErrorKind::Manifest(ManifestProblem::NotJson), "{}", value);
        }
        let e = refused(&format!(r#"{{"name":"x","size":{}}}"#, largest));
        assert_eq!(
            (e.kind(), e.field()),
            (ErrorKind::Manifest(ManifestProblem::WrongFieldType), Some(Field::Size))
        );
        // Integers are numbers of up to 64 bits. A size is any of them but
        // the largest, see below.
        for (text, size) in [("5", 5), ("0", 0), ("18446744073709551614", u64::MAX - 1)] {
            assert_eq!(
                object(&format!(r#"{{"name":"x","size":{}}}"#, text)).size(),
                Some(size),
                "{}",
                text
            );
        }
        // An integer has no sign, not even -0, and is no string of digits.
        for text in [
            "-0",
            "-1",
            r#""-0""#,
            r#""5""#,
            r#""0005""#,
            r#""0""#,
            r#""18446744073709551615""#,
        ] {
            let e = refused(&format!(r#"{{"name":"x","size":{}}}"#, text));
            assert_eq!(
                (e.kind(), e.field()),
                (ErrorKind::Manifest(ManifestProblem::WrongFieldType), Some(Field::Size)),
                "{}",
                text
            );
        }
        // Access modes are numbers in decimal like every other integer, and
        // no strings of octal digits.
        for (text, mode) in [("420", 0o644), ("4095", 0o7777), ("0", 0)] {
            assert_eq!(
                object(&format!(r#"{{"name":"x","mode":{}}}"#, text)).inode().mode(),
                Some(Mode::new(mode).unwrap()),
                "{}",
                text
            );
        }
        for text in [r#""644""#, r#""0644""#, r#""7777""#] {
            let e = refused(&format!(r#"{{"name":"x","mode":{}}}"#, text));
            assert_eq!(
                (e.kind(), e.field()),
                (ErrorKind::Manifest(ManifestProblem::WrongFieldType), Some(Field::Mode)),
                "{}",
                text
            );
        }
        // The largest ID. An ID is any below (uid_t) -1 but the one that is
        // -1 in 16 bits.
        assert_eq!(
            object(r#"{"name":"x","uid":4294967294,"gid":65534}"#).inode().uid(),
            Some(u32::MAX - 1)
        );
        assert_eq!(
            object(r#"{"name":"x","uid":65536,"gid":65534}"#).inode().gid(),
            Some(65534)
        );
        for (record, field) in [
            (r#"{"name":"x","uid":65535}"#, Field::Uid),
            (r#"{"name":"x","gid":65535}"#, Field::Gid),
            (r#"{"name":"x","uid":4294967295}"#, Field::Uid),
            (r#"{"name":"x","gid":4294967295}"#, Field::Gid),
        ] {
            let e = refused(record);
            assert_eq!(
                (e.kind(), e.field()),
                (ErrorKind::Manifest(ManifestProblem::FieldOutOfRange), Some(field)),
                "{}",
                record
            );
        }
        // A size, a time and a device number are any integer but the
        // largest, which C takes for none of the field.
        let largest = [
            (r#"{"name":"x","size":18446744073709551615}"#, Field::Size),
            (r#"{"mTimeNSec":18446744073709551615,"name":"x"}"#, Field::MtimeNsec),
            (
                r#"{"major":18446744073709551615,"minor":0,"name":"x","type":"blk"}"#,
                Field::Major,
            ),
            (
                r#"{"major":0,"minor":18446744073709551615,"name":"x","type":"chr"}"#,
                Field::Minor,
            ),
            (
                r#"{"contents":[{"encodedSize":18446744073709551615,"encoding":"gzip","file":"a"}],"name":"x"}"#,
                Field::EncodedSize,
            ),
            (
                r#"{"contents":[{"file":"a","originalSize":18446744073709551615}],"name":"x"}"#,
                Field::OriginalSize,
            ),
            (
                r#"{"name":"x","validUntilUSec":18446744073709551615}"#,
                Field::ValidUntilUsec,
            ),
        ];
        for (record, field) in largest {
            let e = refused(record);
            assert_eq!(
                (e.kind(), e.field(), e.to_string()),
                (
                    ErrorKind::Manifest(ManifestProblem::FieldOutOfRange),
                    Some(field),
                    format!("manifest record 1 (x): {} 18446744073709551615 is out of range", field)
                ),
                "{}",
                record
            );
            object(&record.replace("18446744073709551615", "18446744073709551614"));
        }
        // The token 0 says that a file has one name, and the object holds
        // it as no token. It is a field all the same, which a directory
        // does not take, and a FIFO takes no contents without a contents
        // object either.
        assert_eq!(object(r#"{"name":"x","inodeToken":0}"#).inode_token(), None);
        for (record, field) in [
            (r#"{"name":"x","type":"dir","inodeToken":0}"#, Field::InodeToken),
            (r#"{"name":"x","type":"fifo","contents":[]}"#, Field::Contents),
        ] {
            let e = refused(record);
            assert_eq!(
                (e.kind(), e.field()),
                (ErrorKind::Manifest(ManifestProblem::FieldNotPermitted), Some(field)),
                "{}",
                record
            );
        }
        // Contents without an entry imply no file, so a regular file cannot
        // have them, whatever its size. Those of a directory say what
        // missing ones do.
        for record in [
            r#"{"name":"x","contents":[]}"#,
            r#"{"name":"x","size":0,"contents":[]}"#,
        ] {
            let e = refused(record);
            assert_eq!(
                (e.kind(), e.field(), e.to_string()),
                (
                    ErrorKind::Manifest(ManifestProblem::InvalidContents),
                    Some(Field::Contents),
                    "manifest record 1 (x): 'contents' of a regular file has no entries, and implies no file"
                        .to_string()
                ),
                "{}",
                record
            );
        }
        assert_eq!(
            object(r#"{"name":"d","type":"dir","contents":[]}"#),
            object(r#"{"name":"d","type":"dir"}"#)
        );
        // Any validity but revoked is good.
        for (text, validity) in [
            ("good", Validity::Good),
            ("revoked", Validity::Revoked),
            ("REVOKED", Validity::Good),
            ("", Validity::Good),
            ("later", Validity::Good),
        ] {
            assert_eq!(
                object(&format!(r#"{{"name":"x","validity":"{}"}}"#, text))
                    .validity_window()
                    .validity,
                validity,
                "{:?}",
                text
            );
        }
        // Names of users and groups are taken liberally.
        for name in ["root", "Domain Users", "1a", "-a", "\u{e9}", "a\u{85}"] {
            let o = object(&format!(
                r#"{{"name":"x","userName":"{}","groupName":"{}"}}"#,
                name, name
            ));
            assert_eq!(
                (o.inode().user_name(), o.inode().group_name()),
                (Some(name), Some(name))
            );
        }
        // A partition label has room for 36 UTF-16 units.
        let label = "x".repeat(GptPartition::MAX_LABEL_LEN);
        let o = object(&format!(r#"{{"name":"x","gptLabel":"{}"}}"#, label));
        assert_eq!(o.gpt().unwrap().label, Some(label));
        let pairs = "\u{1f600}".repeat(GptPartition::MAX_LABEL_LEN / 2);
        assert!(object(&format!(r#"{{"name":"x","gptLabel":"{}"}}"#, pairs))
            .gpt()
            .is_some());
        for label in [
            format!("{}x", pairs),
            "x".repeat(GptPartition::MAX_LABEL_LEN + 1),
            "a\tb".into(),
            "a\u{85}b".into(),
        ] {
            let e = refused(&format!(
                r#"{{"name":"x","gptLabel":{}}}"#,
                serde_json::Value::from(label.as_str())
            ));
            assert_eq!(
                e.kind(),
                ErrorKind::Manifest(ManifestProblem::WrongFieldType),
                "{:?}",
                label
            );
        }
        // The longest name, and one byte more. A component is not limited
        // on its own.
        let name = "x".repeat(Name::MAX_LEN);
        assert_eq!(object(&format!(r#"{{"name":"{}"}}"#, name)).name(), name.as_str());
        let e = refused(&format!(r#"{{"name":"{}x"}}"#, name));
        assert_eq!(e.kind(), ErrorKind::Manifest(ManifestProblem::InvalidName));
        assert_eq!(e.name_problem(), Some(NameProblem::TooLong));
        assert_eq!(
            e.to_string(),
            format!("manifest record 1 ({}x): name is longer than 4095 bytes", name)
        );
        // A name below one that is reserved for the manifest is reserved as
        // well: its directory cannot be listed, so it could only come out
        // of place.
        let e = refused(r#"{"name":"Uapi16Manifest/x"}"#);
        assert_eq!(e.kind(), ErrorKind::Manifest(ManifestProblem::InvalidName));
        assert_eq!(e.name_problem(), Some(NameProblem::Reserved));
        assert_eq!(
            e.to_string(),
            "manifest record 1 (Uapi16Manifest/x): name is reserved for the manifest"
        );
        // A contents object that refers to its file by what is not a path
        // says why it is not one. A file that belongs to the manifest is
        // one, which no file object can be.
        for (file, reason) in [
            ("../x", NameProblem::DotComponent),
            ("a//b", NameProblem::EmptyComponent),
            ("", NameProblem::Empty),
        ] {
            let e = refused(&format!(r#"{{"name":"x","contents":[{{"file":"{}"}}]}}"#, file));
            assert_eq!(
                e.kind(),
                ErrorKind::Manifest(ManifestProblem::InvalidContents),
                "{}",
                file
            );
            assert_eq!(
                (e.field(), e.name_problem()),
                (Some(Field::File), Some(reason)),
                "{}",
                file
            );
        }
        let object = object(r#"{"name":"x","contents":[{"file":"Uapi16Manifest.d/x"}]}"#);
        assert_eq!(object.contents()[0].file().unwrap(), "Uapi16Manifest.d/x");
    }

    /// A `readOnly` the reader filled in is not one the object has: the
    /// checks of the object, which a writer runs as well, take it for one
    /// that is not there.
    #[test]
    fn filled_in_read_only() {
        let root = r#"{"mediaType":"application/vnd.uapi.16.manifest","features":["mode","read-only"],"mode":365}"#;
        let m = read_whole(&sequence(&[root, r#"{"name":"x","mode":292}"#, TRAILER])).unwrap();
        let (root, object) = (&m.root, &m.objects[0]);
        for inode in [&root.inode, object.inode()] {
            assert_eq!(inode.read_only(), Some(false));
            assert!(inode.own_filled_in().contains(Field::ReadOnly));
            assert!(!inode.is_dos_read_only());
        }
        assert!(root.check_consistency(Subject::root(Some(ROOT_RECORD))).is_ok());
        let subject = Subject::new(object, 1);
        assert_eq!(
            object
                .check_consistency(subject, object.contents().iter().map(ContentsObject::data))
                .unwrap(),
            SizeAndHash::default()
        );
        assert_eq!(
            (root.stated_features(), object.stated_features()),
            (Features::MODE, Features::MODE)
        );
        // A readOnly the object has is held against its mode.
        let mut given = object.clone();
        let read_only = given.inode().read_only();
        given.inode_mut().set_read_only(read_only);
        let e = given
            .check_consistency(
                Subject::new(&given, 1),
                given.contents().iter().map(ContentsObject::data),
            )
            .unwrap_err();
        assert_eq!(
            (e.kind(), e.field()),
            (
                ErrorKind::Manifest(ManifestProblem::Contradiction),
                Some(Field::ReadOnly)
            )
        );
    }

    /// The checks a writer runs on an object it is handed, whose contents
    /// objects no reader checked or filled in, find what a reader finds in
    /// the record of that object.
    #[test]
    fn consistency_of_objects_not_read() {
        let check = |object: &FileObject| {
            let subject = Subject::new(object, 1);
            let contents_data = object
                .contents()
                .iter()
                .map(|contents| contents.check_consistency(subject))
                .collect::<Result<Vec<_>, _>>()?;
            object.check_consistency(subject, contents_data.into_iter())
        };
        let file = |size: Option<u64>, contents: ContentsObject| {
            let mut object = FileObject::new(NameBuf::new("x").unwrap());
            object.set_size(size);
            object.put_contents(vec![contents]);
            object
        };
        let hello = || ContentsObject::new(ContentsLocation::Literal(b"hello".to_vec()));
        assert_eq!(
            check(&file(None, hello())).unwrap(),
            SizeAndHash {
                size: Some(5),
                sha256: None
            }
        );
        let mut beyond = hello();
        beyond.offset = 7;
        let mut headers = ContentsObject::new(ContentsLocation::File(FilePathBuf::new("a").unwrap()));
        headers.http_headers = vec![("A".to_string(), "b".into())].into();
        let mut empty = file(Some(3), hello());
        empty.put_contents(Vec::new());
        empty.set_sha256(EMPTY.parse().ok());
        let mut read_only = file(None, hello());
        read_only.inode_mut().set_mode(Some(Mode::new(0o644).unwrap()));
        read_only.inode_mut().set_read_only(Some(true));
        for (object, record) in [
            (
                file(None, beyond),
                r#"{"name":"x","contents":[{"literal":"aGVsbG8=","offset":7}]}"#.to_string(),
            ),
            (
                file(Some(10), hello()),
                r#"{"name":"x","size":10,"contents":[{"literal":"aGVsbG8="}]}"#.to_string(),
            ),
            (
                file(None, headers),
                r#"{"name":"x","contents":[{"file":"a","httpHeaders":{"A":"b"}}]}"#.to_string(),
            ),
            (empty, format!(r#"{{"name":"x","size":3,"sha256":"{}"}}"#, EMPTY)),
            (
                read_only,
                r#"{"name":"x","mode":420,"readOnly":true,"contents":[{"literal":"aGVsbG8="}]}"#.to_string(),
            ),
        ] {
            let e = check(&object).unwrap_err();
            let read = refused(&record);
            assert_eq!((e.kind(), e.field()), (read.kind(), read.field()), "{}", record);
        }
    }

    /// set_contents() holds the object against its contents objects, also
    /// against one whose offset is beyond its data, which its own check
    /// refuses. There is no rest of the data from that offset on, and the
    /// size the object has stays.
    #[test]
    fn set_contents_with_an_offset_beyond_the_data() {
        let file = |offset: u64, original_size: u64| {
            let mut contents = ContentsObject::new(ContentsLocation::File(FilePathBuf::new("a").unwrap()));
            contents.set_offset(offset);
            contents.set_original_size(Some(original_size));
            contents
        };
        let mut headers = ContentsObject::new(ContentsLocation::Implied);
        headers
            .set_http_headers(vec![("A".to_string(), "b".to_string())])
            .unwrap();
        headers.set_original_size(Some(0));
        headers.set_offset(1);
        let mut encoded = ContentsObject::new(ContentsLocation::Literal(b"hello".to_vec()));
        encoded.set_encoding(Some("gzip".to_string()));
        encoded.set_original_size(Some(3));
        encoded.set_offset(4);
        let whole = ContentsObject::new(ContentsLocation::File(FilePathBuf::new("a").unwrap()));
        for (size, contents) in [
            (None, vec![file(6, 5)]),
            (Some(1), vec![file(6, 5)]),
            (None, vec![headers]),
            (None, vec![encoded]),
            (None, vec![whole, file(5, 4)]),
            (None, vec![file(u64::MAX, 0)]),
        ] {
            let mut object = FileObject::new(NameBuf::new("x").unwrap());
            object.set_size(size);
            object.set_contents(contents);
            assert_eq!(object.size(), size, "{:?}", object);
            assert!(!object.filled_in().contains(Field::Size), "{:?}", object);
        }
        // An object a reader read, with the offset set beyond the data.
        let mut object = object(r#"{"name":"x","contents":[{"file":"a","originalSize":5}]}"#);
        assert_eq!(object.size(), Some(5));
        let mut contents = object.take_contents();
        contents[0].set_offset(6);
        object.set_contents(contents);
        assert_eq!(object.size(), None);
        assert!(!object.filled_in().contains(Field::Size));
    }

    /// A file object fills in again what follows from its contents objects
    /// when its size or its hash is set, in whatever order the three come,
    /// and whatever `readOnly` and `mode` say. Taking away a size or a hash
    /// that follows leaves it filled in.
    #[test]
    fn filled_in_again() {
        let hash = Sha256::digest(b"hello");
        let mut whole = ContentsObject::new(ContentsLocation::File(FilePathBuf::new("blob").unwrap()));
        whole.set_original_size(Some(5));
        whole.set_original_sha256(Some(hash));
        let mut object = FileObject::new(NameBuf::new("x").unwrap());
        object.set_contents(vec![whole]);
        assert_eq!((object.size(), object.sha256()), (Some(5), Some(hash)));
        // A size that is set keeps the hash that follows, and a hash that is
        // set keeps the size.
        object.set_size(Some(5));
        assert_eq!(object.sha256(), Some(hash));
        assert!(object.filled_in().contains(Field::Sha256) && !object.filled_in().contains(Field::Size));
        object.set_size(None);
        object.set_sha256(Some(hash));
        assert_eq!(object.size(), Some(5));
        assert!(object.filled_in().contains(Field::Size) && !object.filled_in().contains(Field::Sha256));
        // Taken away, both follow again.
        object.set_sha256(None);
        assert_eq!((object.size(), object.sha256()), (Some(5), Some(hash)));
        assert!(object.filled_in().contains(Field::Size) && object.filled_in().contains(Field::Sha256));
        // A part of the data has no hash that follows.
        object.set_size(Some(3));
        assert_eq!(object.sha256(), None);
        // `readOnly` and `mode` that contradict each other leave the size
        // and the hash to follow, though a writer refuses the object.
        object.set_size(None);
        object.inode_mut().set_read_only(Some(true));
        object.inode_mut().set_mode(Some(Mode::new(0o644).unwrap()));
        object.set_size(Some(5));
        assert_eq!(object.sha256(), Some(hash));
        assert!(object
            .check_consistency(Subject::new(&object, ROOT_RECORD), std::iter::empty())
            .is_err());
    }

    /// `gptFlags` holds the flags that `gptFlagNoAuto`,
    /// `gptFlagGrowFileSystem` and `readOnly` give one each, and the two
    /// agree. Where the manifest lists the feature of one of the three, an
    /// object without the field has its flag cleared. An object without
    /// `gptFlags` contradicts none of them: where the manifest lists
    /// `gpt-flags`, it has only those flags set whose fields are true.
    #[test]
    fn partition_flags() {
        let (no_auto, grow) = (GptPartition::FLAG_NO_AUTO, GptPartition::FLAG_GROW_FILE_SYSTEM);
        let read_only = GptPartition::FLAG_READ_ONLY;
        let listed = Features::GPT_FLAGS
            | Features::GPT_FLAG_NO_AUTO
            | Features::GPT_FLAG_GROW_FILE_SYSTEM
            | Features::READ_ONLY;
        let check = |features: Features, record: &str| {
            let o = object(record);
            o.check_partition_flags(features, Subject::new(&o, None))
        };
        for (features, record) in [
            (
                Features::NONE,
                format!(r#"{{"name":"x","gptFlags":{},"gptFlagNoAuto":true}}"#, no_auto),
            ),
            (
                Features::NONE,
                format!(
                    r#"{{"name":"x","gptFlags":{},"gptFlagGrowFileSystem":true,"gptFlagNoAuto":false}}"#,
                    grow
                ),
            ),
            (
                Features::NONE,
                format!(r#"{{"name":"x","gptFlags":{},"readOnly":true}}"#, read_only),
            ),
            (Features::NONE, r#"{"name":"x","gptFlags":0,"readOnly":false}"#.into()),
            // Without the features nothing is known of a field that is not
            // there.
            (
                Features::NONE,
                format!(r#"{{"name":"x","gptFlags":{}}}"#, no_auto | grow | read_only),
            ),
            (
                Features::NONE,
                r#"{"name":"x","readOnly":true,"gptFlagNoAuto":true}"#.into(),
            ),
            // With them, it is cleared.
            (listed, r#"{"name":"x"}"#.into()),
            (listed, r#"{"name":"x","gptFlags":0}"#.into()),
            (listed, r#"{"name":"x","readOnly":false,"gptFlagNoAuto":false}"#.into()),
            (
                listed,
                format!(
                    r#"{{"name":"x","gptFlags":{},"gptFlagNoAuto":true,"readOnly":true}}"#,
                    no_auto | read_only
                ),
            ),
            // Without gptFlags, a field that is true contradicts nothing.
            (listed, r#"{"name":"x","readOnly":true}"#.into()),
            (listed, r#"{"name":"x","gptFlagGrowFileSystem":true}"#.into()),
            (listed, r#"{"name":"x","readOnly":true,"gptFlagNoAuto":true}"#.into()),
            (
                listed,
                r#"{"name":"x","readOnly":true,"gptFlagNoAuto":true,"gptFlagGrowFileSystem":true}"#.into(),
            ),
            // Only a regular file has gptFlags.
            (listed, r#"{"name":"x","type":"dir","readOnly":true}"#.into()),
            (listed, r#"{"name":"x","type":"lnk","readOnly":true}"#.into()),
        ] {
            assert!(check(features, &record).is_ok(), "{:?} {}", features, record);
        }
        // readOnly true with the read-only flag clear, and false with it
        // set, and the same for the fields of the other flags, also where
        // the field is not there and the manifest lists its feature.
        for (features, record, field, why) in [
            (
                Features::NONE,
                r#"{"name":"x","gptFlags":0,"readOnly":true}"#.to_string(),
                Field::ReadOnly,
                "",
            ),
            (
                Features::NONE,
                format!(r#"{{"name":"x","gptFlags":{},"readOnly":false}}"#, read_only),
                Field::ReadOnly,
                "",
            ),
            (
                listed,
                r#"{"name":"x","gptFlags":0,"readOnly":true}"#.to_string(),
                Field::ReadOnly,
                "",
            ),
            (
                listed,
                format!(r#"{{"name":"x","gptFlags":{}}}"#, read_only),
                Field::ReadOnly,
                " ('readOnly' is not there, which means false as the manifest lists 'read-only')",
            ),
            (
                Features::NONE,
                format!(r#"{{"name":"x","gptFlags":{},"gptFlagNoAuto":false}}"#, no_auto),
                Field::GptFlagNoAuto,
                "",
            ),
            (
                listed,
                format!(r#"{{"name":"x","gptFlags":{}}}"#, no_auto),
                Field::GptFlagNoAuto,
                " ('gptFlagNoAuto' is not there, which means false as the manifest lists 'gpt-flag-no-auto')",
            ),
            (
                listed,
                r#"{"name":"x","gptFlags":0,"gptFlagGrowFileSystem":true}"#.to_string(),
                Field::GptFlagGrowFileSystem,
                "",
            ),
            (
                listed,
                format!(r#"{{"name":"x","gptFlags":{}}}"#, grow),
                Field::GptFlagGrowFileSystem,
                concat!(
                    " ('gptFlagGrowFileSystem' is not there, which means false as the manifest lists ",
                    "'gpt-flag-grow-file-system')"
                ),
            ),
        ] {
            let e = check(features, &record).unwrap_err();
            // The error is about gptFlags, which the object has.
            assert_eq!(
                (e.kind(), e.field()),
                (
                    ErrorKind::Manifest(ManifestProblem::Contradiction),
                    Some(Field::GptFlags)
                ),
                "{}",
                record
            );
            assert_eq!(
                e.to_string(),
                format!(
                    "file object (x): 'gptFlags' and '{}' contradict each other{}",
                    field, why
                )
            );
        }
    }

    #[test]
    fn flags_and_the_file_system() {
        let o = object(r#"{"name":"x","flagHidden":true,"flagArchive":false,"flagNoCow":null}"#);
        assert_eq!(o.dos_flags().get(DosFlags::HIDDEN), Some(true));
        assert_eq!(o.dos_flags().get(DosFlags::ARCHIVE), Some(false));
        assert_eq!(o.inode().flags().get(InodeFlags::NO_COW), None);
        let dir = object(r#"{"name":"d","type":"dir","flagImmutable":true,"flagSystem":true}"#);
        assert_eq!(
            (dir.dos_flags().set, dir.inode().flags().set),
            (DosFlags::SYSTEM, InodeFlags::IMMUTABLE)
        );
        // Only regular files and directories have flags. The root has no
        // DOS attributes, see what_the_root_cannot_have().
        for (record, field) in [
            (r#"{"name":"l","type":"lnk","flagHidden":true}"#, Field::FlagHidden),
            (r#"{"name":"f","type":"fifo","flagNoDump":false}"#, Field::FlagNoDump),
        ] {
            let e = refused(record);
            assert_eq!(
                (e.kind(), e.field()),
                (ErrorKind::Manifest(ManifestProblem::FieldNotPermitted), Some(field)),
                "{}",
                record
            );
        }
        assert_eq!(
            refused(r#"{"name":"x","flagHidden":"x"}"#).kind(),
            ErrorKind::Manifest(ManifestProblem::WrongFieldType)
        );
        let root = RecordDecoder::root(concat!(
            r#"{"mediaType":"application/vnd.uapi.16.manifest","flagImmutable":true,"fatSerial":"1234-abcd","#,
            r#""fsUUID":"11111111-2222-3333-4444-555555555555","fsLabel":"ESP","order":"codepoint","#,
            r#""features":["flag-immutable","x-later","size"]}"#
        ))
        .unwrap();
        assert_eq!(root.inode.flags().get(InodeFlags::IMMUTABLE), Some(true));
        assert_eq!(
            root.stated_features(),
            Features::FLAG_IMMUTABLE | Features::FAT_SERIAL | Features::FS_UUID | Features::FS_LABEL
        );
        let identity = &root.file_system;
        assert_eq!(identity.fat_serial, Some(FatSerial(0x1234_abcd)));
        assert_eq!(identity.label.as_deref(), Some("ESP"));
        assert_eq!(root.order, Some(Order::Codepoint));
        // A feature the specification does not have is passed over.
        assert_eq!(root.features, Features::FLAG_IMMUTABLE | Features::SIZE);
        // An order the specification does not have is none.
        let root = RecordDecoder::root(r#"{"mediaType":"application/vnd.uapi.16.manifest","order":"later"}"#).unwrap();
        assert_eq!(root.order, None);
        for root in [
            r#"{"mediaType":"application/vnd.uapi.16.manifest","flagHidden":true}"#,
            r#"{"mediaType":"application/vnd.uapi.16.manifest","features":["size","size"]}"#,
            r#"{"mediaType":"application/vnd.uapi.16.manifest","features":"size"}"#,
            r#"{"mediaType":"application/vnd.uapi.16.manifest","fatSerial":"1234ABCD"}"#,
            r#"{"mediaType":"application/vnd.uapi.16.manifest","fsLabel":"a\u0007"}"#,
        ] {
            assert!(RecordDecoder::root(root).is_err(), "{}", root);
        }
        // These belong to the root file object alone.
        for (record, field) in [
            (r#"{"name":"x","order":"codepoint"}"#, Field::Order),
            (r#"{"name":"x","order":"later"}"#, Field::Order),
            (r#"{"name":"x","complete":"no"}"#, Field::Complete),
            (r#"{"name":"x","complete":"yes"}"#, Field::Complete),
            (r#"{"name":"x","features":[]}"#, Field::Features),
            (r#"{"name":"x","fsLabel":"ESP"}"#, Field::FsLabel),
            (r#"{"name":"x","fatSerial":"1234-ABCD"}"#, Field::FatSerial),
            (
                r#"{"name":"x","fsUUID":"11111111-2222-3333-4444-555555555555"}"#,
                Field::FsUuid,
            ),
            (
                r#"{"name":"x","gptDiskUuid":"11111111-2222-3333-4444-555555555555"}"#,
                Field::GptDiskUuid,
            ),
        ] {
            let e = refused(record);
            assert_eq!(
                (e.kind(), e.field()),
                (ErrorKind::Manifest(ManifestProblem::FieldNotPermitted), Some(field)),
                "{}",
                record
            );
        }
    }

    /// `complete` declares which files the manifest lists: one of the values
    /// of the specification, `no` for any other string, as it asks, and
    /// `yes` where it is null, as where the root has no such field. Any value
    /// but a string is refused.
    #[test]
    fn completeness() {
        let root = |value: &str| {
            let record = format!(
                r#"{{"mediaType":"application/vnd.uapi.16.manifest","complete":{}}}"#,
                value
            );
            RecordDecoder::root(&record)
        };
        for (value, complete) in [
            (r#""yes""#, Complete::Yes),
            (r#""no-dir""#, Complete::NoDir),
            (r#""no""#, Complete::No),
            (r#""later""#, Complete::No),
            (r#""Yes""#, Complete::No),
            (r#""""#, Complete::No),
            ("null", Complete::Yes),
        ] {
            assert_eq!(root(value).unwrap().complete, complete, "{}", value);
        }
        for value in ["true", "0", "[]", r#"["yes"]"#, r#"{"complete":"yes"}"#] {
            let e = root(value).unwrap_err();
            assert_eq!(
                (e.kind(), e.field()),
                (
                    ErrorKind::Manifest(ManifestProblem::WrongFieldType),
                    Some(Field::Complete)
                ),
                "{}",
                value
            );
            assert_eq!(
                e.to_string(),
                "manifest record 0: 'complete' is not a string",
                "{}",
                value
            );
        }
        // Null is no field, also on another file object.
        assert_eq!(object(r#"{"name":"x","complete":null}"#).name(), "x");
    }

    #[test]
    fn extended_attributes() {
        let attributes = |text: &str| {
            let object = object(&format!(r#"{{"name":"x","extendedAttributes":{}}}"#, text));
            object.inode().user_xattr_map().cloned()
        };
        // Nothing is said about the namespace, or it is empty.
        assert_eq!(attributes("{}"), None);
        assert_eq!(attributes(r#"{"user":null}"#), None);
        assert_eq!(attributes(r#"{"other":{"a":"b"},"users":5}"#), None);
        assert_eq!(attributes(r#"{"user":{}}"#), Some(BTreeMap::new()));
        assert_eq!(attributes(r#"{"user":{"k":null}}"#), Some(BTreeMap::new()));
        let listed = attributes(concat!(
            r#"{"other":5,"user":{"b":{"text":"2"},"a":{"base64":"AAE="},"c":{"text":""},"#,
            r#""d":{"text":"t","base64":null,"more":1}}}"#
        ))
        .unwrap();
        let listed: Vec<(&str, &[u8])> = listed.iter().map(|(k, v)| (k.as_str(), &v[..])).collect();
        assert_eq!(listed, [("a", &[0u8, 1][..]), ("b", b"2"), ("c", b""), ("d", b"t")]);
        // A value that holds a NUL has to be written in Base64, and a
        // text with a noncharacter is no string of a manifest at all.
        for text in [r#"x\u0000y"#, r#"\uffff"#, "\u{fdd0}"] {
            let e = refused(&format!(
                r#"{{"name":"x","extendedAttributes":{{"user":{{"e":{{"text":"{}"}}}}}}}}"#,
                text
            ));
            assert_eq!(
                e.kind(),
                ErrorKind::Manifest(ManifestProblem::InvalidString),
                "{}",
                text
            );
        }
    }

    #[test]
    fn fills_in_what_follows() {
        let empty: Sha256 = EMPTY.parse().unwrap();
        let hello: Sha256 = HELLO.parse().unwrap();
        // The size 0 and the hash of no data go together.
        let o = object(r#"{"name":"x","size":0}"#);
        assert_eq!((o.size(), o.sha256()), (Some(0), Some(empty)));
        let o = object(&format!(r#"{{"name":"x","sha256":"{}"}}"#, EMPTY));
        assert_eq!((o.size(), o.sha256()), (Some(0), Some(empty)));
        let o = object(&format!(r#"{{"name":"x","type":"dir","sha256":"{}"}}"#, EMPTY));
        assert_eq!(o.size(), Some(0));
        // A literal says how long it is.
        let o = object(r#"{"name":"x","contents":[{"literal":"aGVsbG8="}]}"#);
        assert_eq!(o.size(), Some(5));
        assert_eq!(
            (o.contents()[0].encoded_size, o.contents()[0].original_size),
            (Some(5), Some(5))
        );
        let o = object(r#"{"name":"x","contents":[{"literal":"aGVsbG8=","offset":2}]}"#);
        assert_eq!(o.size(), Some(3));
        let o = object(r#"{"name":"x","contents":[{"literal":""}]}"#);
        assert_eq!((o.size(), o.sha256()), (Some(0), Some(empty)));
        // An encoded literal says how long the encoded data is.
        let o = object(
            r#"{"name":"x","size":5,"contents":[{"literal":"H4sIAAAAAAAAA8tIzcnJBwCGphA2BQAAAA==","encoding":"GZIP"}]}"#,
        );
        let contents = &o.contents()[0];
        assert_eq!(contents.encoding.as_deref(), Some("gzip"));
        assert_eq!((contents.encoded_size, contents.original_size), (Some(25), None));
        // Without an encoding the encoded data is the original data.
        let o = object(&format!(
            r#"{{"name":"x","contents":[{{"file":"a","encodedSize":5,"originalSha256":"{}"}}]}}"#,
            HELLO
        ));
        let contents = &o.contents()[0];
        assert_eq!((contents.encoded_size, contents.original_size), (Some(5), Some(5)));
        assert_eq!(
            (contents.encoded_sha256, contents.original_sha256),
            (Some(hello), Some(hello))
        );
        // The object is the whole of the contents: their size and hash are
        // its own.
        assert_eq!((o.size(), o.sha256()), (Some(5), Some(hello)));
        // It is a part of them: the size follows, the hash does not.
        let o = object(&format!(
            r#"{{"name":"x","contents":[{{"file":"a","offset":2,"originalSize":5,"originalSha256":"{}"}}]}}"#,
            HELLO
        ));
        assert_eq!((o.size(), o.sha256()), (Some(3), None));
        let o = object(&format!(
            r#"{{"name":"x","size":3,"sha256":"{}","contents":[{{"file":"a","originalSize":5,"originalSha256":"{}"}}]}}"#,
            HELLO, WORLD
        ));
        assert_eq!((o.size(), o.sha256()), (Some(3), Some(hello)));
        // Every contents object that gives a size gives the same one,
        // whichever comes first.
        let o = object(
            r#"{"name":"x","contents":[{"file":"a","originalSize":5,"offset":1},{"file":"b","originalSize":4}]}"#,
        );
        assert_eq!(o.size(), Some(4));
        for contents in [
            [r#"{"file":"a","originalSize":5}"#, r#"{"file":"b","originalSize":4}"#],
            [r#"{"literal":"YWJj"}"#, r#"{"literal":"YWJjZA=="}"#],
            [
                r#"{"url":"https://example.com/x","originalSize":3}"#,
                r#"{"literal":"YWJjZA=="}"#,
            ],
        ] {
            for [first, second] in [contents, [contents[1], contents[0]]] {
                let e = refused(&format!(r#"{{"name":"x","contents":[{},{}]}}"#, first, second));
                assert_eq!(
                    (e.kind(), e.field()),
                    (
                        ErrorKind::Manifest(ManifestProblem::Contradiction),
                        Some(Field::Contents)
                    ),
                    "{} {}",
                    first,
                    second
                );
            }
        }
        // A size that follows from the contents objects is held against
        // the hash, as one that is given.
        for record in [
            format!(r#"{{"name":"x","sha256":"{}","contents":[{{"literal":""}}]}}"#, HELLO),
            format!(
                r#"{{"name":"x","contents":[{{"literal":"","originalSha256":"{}"}}]}}"#,
                HELLO
            ),
            format!(
                r#"{{"name":"x","sha256":"{}","contents":[{{"literal":"aGVsbG8="}}]}}"#,
                EMPTY
            ),
        ] {
            let e = refused(&record);
            assert_eq!(
                e.kind(),
                ErrorKind::Manifest(ManifestProblem::Contradiction),
                "{}",
                record
            );
        }
    }

    /// add_contents_object() adds one contents object at a time, after those
    /// the object has, and the object is then what set_contents() makes of all
    /// of them: what is filled in, the marks of it and the features the
    /// object states, also where the contents objects contradict each
    /// other, and for a symbolic link.
    #[test]
    fn add_contents_object_fills_in_what_set_contents_does() {
        let hello: Option<Sha256> = HELLO.parse().ok();
        let world: Option<Sha256> = WORLD.parse().ok();
        let literal = || ContentsObject::new(ContentsLocation::Literal(b"hello".to_vec()));
        let file = || ContentsObject::new(ContentsLocation::File(FilePathBuf::new("a").unwrap()));
        let whole = || ContentsObject {
            original_size: Some(5),
            original_sha256: hello,
            ..file()
        };
        let lists = [
            vec![literal()],
            vec![whole(), literal()],
            vec![
                whole(),
                ContentsObject {
                    original_sha256: world,
                    ..literal()
                },
            ],
            vec![
                ContentsObject {
                    offset: 2,
                    original_size: Some(7),
                    ..file()
                },
                literal(),
                whole(),
            ],
        ];
        for inode_type in [InodeType::Regular, InodeType::Symlink] {
            for contents in &lists {
                let mut set = FileObject::new(NameBuf::new("x").unwrap());
                set.set_inode_type(inode_type);
                set.set_size(Some(5));
                set.set_contents(contents.clone());
                let mut added = FileObject::new(NameBuf::new("x").unwrap());
                added.set_inode_type(inode_type);
                added.set_size(Some(5));
                for one in contents {
                    added.add_contents_object(one.clone());
                }
                assert_eq!(added, set, "{:?}", contents);
                assert_eq!(added.stated_features(), set.stated_features(), "{:?}", contents);
            }
        }
    }

    /// add_contents_object() checks the contents object it adds, and keeps
    /// what was found of those before it. The object is still what
    /// set_contents() makes of all of them with the type, the size and the
    /// hash it has in the end, also where these changed between adds: a
    /// literal is held against the hash again where the hash or the size
    /// changed since, or where a contents object added after it gives the
    /// hash. One that a reader refuses gives nothing for the object, also
    /// once more are added, and nothing is checked while the type has no
    /// data.
    #[test]
    fn add_contents_object_between_other_changes() {
        /// A change of an object.
        #[derive(Clone, Debug)]
        enum Change {
            Add(Box<ContentsObject>),
            SetType(InodeType),
            SetSize(Option<u64>),
            SetSha256(Option<Sha256>),
        }
        use Change::*;
        let hello: Option<Sha256> = HELLO.parse().ok();
        let world: Option<Sha256> = WORLD.parse().ok();
        let he = Some(Sha256::digest(b"he"));
        let literal = |data: &[u8]| Add(Box::new(ContentsObject::new(ContentsLocation::Literal(data.to_vec()))));
        let whole = Add(Box::new(ContentsObject {
            original_size: Some(5),
            original_sha256: hello,
            ..ContentsObject::new(ContentsLocation::File(FilePathBuf::new("a").unwrap()))
        }));
        let refused = Add(Box::new(ContentsObject::new(ContentsLocation::Url("no URI".into()))));
        let cases = [
            vec![SetSha256(hello), literal(b"hello"), SetSha256(world)],
            vec![SetSha256(hello), literal(b"hello"), SetSha256(world), SetSha256(hello)],
            vec![SetSha256(he), SetSize(Some(2)), literal(b"hello"), SetSize(None)],
            vec![
                SetSha256(he),
                SetSize(Some(2)),
                literal(b"hello"),
                literal(b"hex"),
                SetSize(Some(3)),
            ],
            vec![literal(b"hello"), whole.clone()],
            vec![literal(b"world"), whole.clone()],
            vec![
                SetSha256(hello),
                literal(b"hello"),
                literal(b"hello"),
                literal(b"world"),
            ],
            vec![refused.clone(), literal(b"hello"), whole.clone()],
            vec![literal(b"hello"), refused, whole.clone()],
            vec![
                SetType(InodeType::Fifo),
                literal(b"hello"),
                whole.clone(),
                SetType(InodeType::Regular),
            ],
            vec![
                literal(b"world"),
                SetType(InodeType::Fifo),
                whole,
                SetType(InodeType::Regular),
            ],
        ];
        for changes in cases {
            let mut added = FileObject::new(NameBuf::new("x").unwrap());
            let mut set = FileObject::new(NameBuf::new("x").unwrap());
            let mut contents = Vec::new();
            for change in &changes {
                for object in [&mut added, &mut set] {
                    match change {
                        Add(_) => {}
                        SetType(inode_type) => object.set_inode_type(*inode_type),
                        SetSize(size) => object.set_size(*size),
                        SetSha256(sha256) => object.set_sha256(*sha256),
                    }
                }
                if let Add(one) = change {
                    added.add_contents_object(ContentsObject::clone(one));
                    contents.push(ContentsObject::clone(one));
                }
            }
            set.set_contents(contents);
            assert_eq!(added, set, "{:?}", changes);
        }
    }

    /// set_contents() fills in what a reader fills in for the same record,
    /// marks and all. Where a contents object has fields that contradict
    /// each other or a value a reader refuses, a reader refuses the record,
    /// and set_contents() fills in nothing for the object: neither its size
    /// nor its hash.
    #[test]
    fn set_contents_fills_in_what_a_reader_does() {
        let hello: Option<Sha256> = HELLO.parse().ok();
        let world: Option<Sha256> = WORLD.parse().ok();
        let literal = || ContentsObject::new(ContentsLocation::Literal(b"hello".to_vec()));
        let file = || ContentsObject::new(ContentsLocation::File(FilePathBuf::new("a").unwrap()));
        let set = |size: Option<u64>, sha256: Option<Sha256>, contents: Vec<ContentsObject>| {
            let mut object = FileObject::new(NameBuf::new("x").unwrap());
            object.set_size(size);
            object.set_sha256(sha256);
            object.set_contents(contents);
            object
        };
        // The literal "hello" with the hash of "world" gave the object the
        // size 5 and the hash of "world".
        let mut contents = literal();
        contents.set_original_size(Some(5));
        contents.set_original_sha256(world);
        let object = set(None, None, vec![contents]);
        assert_eq!((object.size(), object.sha256()), (None, None));
        assert!(object.filled_in().is_empty() && object.contents()[0].filled_in().is_empty());
        let e = refused(&format!(
            r#"{{"name":"x","contents":[{{"literal":"aGVsbG8=","originalSize":5,"originalSha256":"{}"}}]}}"#,
            WORLD
        ));
        assert_eq!(
            (e.kind(), e.field()),
            (
                ErrorKind::Manifest(ManifestProblem::Contradiction),
                Some(Field::Literal)
            )
        );
        // Contents objects that agree give what a reader gives.
        let he = Sha256::digest(b"he");
        for (record, object) in [
            (
                r#"{"name":"x","contents":[{"literal":"aGVsbG8="}]}"#.to_string(),
                set(None, None, vec![literal()]),
            ),
            (
                format!(
                    r#"{{"name":"x","contents":[{{"literal":"aGVsbG8=","originalSha256":"{}"}}]}}"#,
                    HELLO
                ),
                set(
                    None,
                    None,
                    vec![ContentsObject {
                        original_sha256: hello,
                        ..literal()
                    }],
                ),
            ),
            (
                format!(
                    r#"{{"name":"x","size":2,"sha256":"{}","contents":[{{"literal":"aGVsbG8="}}]}}"#,
                    he
                ),
                set(Some(2), Some(he), vec![literal()]),
            ),
            (
                r#"{"name":"x","contents":[{"file":"a","offset":2,"originalSize":7}]}"#.to_string(),
                set(
                    None,
                    None,
                    vec![ContentsObject {
                        offset: 2,
                        original_size: Some(7),
                        ..file()
                    }],
                ),
            ),
            (
                format!(
                    r#"{{"name":"x","contents":[{{"file":"a","originalSize":5,"originalSha256":"{}"}},{{"literal":"aGVsbG8="}}]}}"#,
                    HELLO
                ),
                set(
                    None,
                    None,
                    vec![
                        ContentsObject {
                            original_size: Some(5),
                            original_sha256: hello,
                            ..file()
                        },
                        literal(),
                    ],
                ),
            ),
            (
                r#"{"name":"x","contents":[{"file":"a","encoding":"gzip","encodedSize":3,"originalSize":5}]}"#
                    .to_string(),
                set(
                    None,
                    None,
                    vec![ContentsObject {
                        encoding: Some("gzip".into()),
                        encoded_size: Some(3),
                        original_size: Some(5),
                        ..file()
                    }],
                ),
            ),
            (
                r#"{"name":"x","contents":[{"url":"https://example.com/x","httpHeaders":{"A":"b"},"originalSize":5}]}"#
                    .to_string(),
                set(
                    None,
                    None,
                    vec![ContentsObject {
                        http_headers: vec![("A".into(), "b".into())].into(),
                        original_size: Some(5),
                        ..ContentsObject::new(ContentsLocation::Url("https://example.com/x".into()))
                    }],
                ),
            ),
        ] {
            assert_eq!(object, self::object(&record), "{}", record);
        }
        // A contents object that contradicts itself, also next to one that
        // agrees, which is filled in all the same.
        for (record, contents) in [
            (
                r#"{"name":"x","contents":[{"file":"a","encodedSize":3,"originalSize":5}]}"#.to_string(),
                vec![ContentsObject {
                    encoded_size: Some(3),
                    original_size: Some(5),
                    ..file()
                }],
            ),
            (
                format!(
                    r#"{{"name":"x","contents":[{{"file":"a","originalSize":5,"originalSha256":"{}"}},{{"literal":"aGVsbG8=","originalSha256":"{}"}}]}}"#,
                    HELLO, WORLD
                ),
                vec![
                    ContentsObject {
                        original_size: Some(5),
                        original_sha256: hello,
                        ..file()
                    },
                    ContentsObject {
                        original_sha256: world,
                        ..literal()
                    },
                ],
            ),
        ] {
            let e = refused(&record);
            assert_eq!(
                e.kind(),
                ErrorKind::Manifest(ManifestProblem::Contradiction),
                "{}",
                record
            );
            let object = set(None, None, contents);
            assert_eq!((object.size(), object.sha256()), (None, None), "{}", record);
            assert!(object.filled_in().is_empty(), "{}", record);
            assert!(object.contents().last().unwrap().filled_in().is_empty(), "{}", record);
            if let [agrees, _] = object.contents() {
                assert!(agrees.filled_in().contains(Field::EncodedSize), "{}", record);
            }
        }
        // A contents object with a value a reader refuses: a URL that is no
        // absolute URI, an encoding without a name, and a name that is not
        // one of an HTTP header field.
        let relative = || ContentsObject::new(ContentsLocation::Url("example.com/x".into()));
        let https = || ContentsObject::new(ContentsLocation::Url("https://example.com/x".into()));
        for (record, contents, field) in [
            (
                r#"{"name":"x","contents":[{"url":"example.com/x","originalSize":5}]}"#,
                ContentsObject {
                    original_size: Some(5),
                    ..relative()
                },
                Field::Url,
            ),
            (
                r#"{"name":"x","contents":[{"literal":"aGVsbG8=","encoding":"","originalSize":5}]}"#,
                ContentsObject {
                    encoding: Some(String::new()),
                    original_size: Some(5),
                    ..literal()
                },
                Field::Encoding,
            ),
            (
                r#"{"name":"x","contents":[{"url":"https://example.com/x","httpHeaders":{"bad name":"b"},"originalSize":5}]}"#,
                ContentsObject {
                    http_headers: vec![("bad name".into(), "b".into())].into(),
                    original_size: Some(5),
                    ..https()
                },
                Field::HttpHeaders,
            ),
        ] {
            let e = refused(record);
            assert_eq!(
                (e.kind(), e.field()),
                (ErrorKind::Manifest(ManifestProblem::InvalidContents), Some(field)),
                "{}",
                record
            );
            let object = set(None, None, vec![contents.clone()]);
            assert_eq!((object.size(), object.sha256()), (None, None), "{}", record);
            assert!(object.filled_in().is_empty(), "{}", record);
            assert_eq!(object.contents(), [contents], "{}", record);
        }
        // As many contents objects as a reader takes, and one more, for
        // which nothing is filled in at all.
        let one = ContentsObject {
            original_size: Some(5),
            ..file()
        };
        let many = |n: usize| {
            let record = vec![r#"{"file":"a","originalSize":5}"#; n].join(",");
            (
                format!(r#"{{"name":"x","contents":[{}]}}"#, record),
                set(None, None, vec![one.clone(); n]),
            )
        };
        let (record, object) = many(MAX_CONTENTS);
        assert_eq!(object.size(), Some(5));
        assert_eq!(object, self::object(&record));
        let (record, object) = many(MAX_CONTENTS + 1);
        assert_eq!(
            refused(&record).to_string(),
            "manifest record 1 (x): more than 256 contents entries"
        );
        assert_eq!((object.size(), object.sha256()), (None, None));
        assert!(object.filled_in().is_empty());
        assert!(object.contents().iter().all(|contents| *contents == one));
    }

    /// A reader takes a URL of any scheme and the encoding that stands for
    /// none, which a consumer refuses, and the writer writes them back as
    /// they were. A URL that is no absolute URI and an encoding without a
    /// name are refused by both, see tests/refused.jsonl and the tests of
    /// the writer.
    #[test]
    fn takes_any_scheme_and_identity() {
        for (contents, url, encoding) in [
            (r#"{"url":"ftp://example.com/x"}"#, Some("ftp://example.com/x"), None),
            (
                r#"{"url":"HTTPS://example.com/x"}"#,
                Some("HTTPS://example.com/x"),
                None,
            ),
            (r#"{"url":"HTTP://example.com/x"}"#, Some("HTTP://example.com/x"), None),
            (
                r#"{"url":"Https://example.com/x"}"#,
                Some("Https://example.com/x"),
                None,
            ),
            (r#"{"url":"file:///srv/x"}"#, Some("file:///srv/x"), None),
            (r#"{"url":"urn:x-a.b+c:d"}"#, Some("urn:x-a.b+c:d"), None),
            (r#"{"file":"a","encoding":"identity"}"#, None, Some("identity")),
            (r#"{"file":"a","encoding":"IDENTITY"}"#, None, Some("identity")),
            (
                r#"{"url":"ftp://example.com/x","encoding":"Identity"}"#,
                Some("ftp://example.com/x"),
                Some("identity"),
            ),
        ] {
            let record = format!(r#"{{"name":"x","contents":[{}]}}"#, contents);
            let read = object(&record);
            assert_eq!(read.contents()[0].url(), url, "{}", record);
            assert_eq!(read.contents()[0].encoding(), encoding, "{}", record);
            let written = crate::testing::record(&read);
            assert_eq!(object(&written), read, "{}", written);
        }
    }

    #[test]
    fn contents_objects() {
        let contents = |text: &str| object(&format!(r#"{{"name":"x","contents":[{}]}}"#, text)).contents()[0].clone();
        assert_eq!(contents("{}"), ContentsObject::default());
        assert_eq!(
            contents(r#"{"file":null,"url":null,"literal":null,"offset":null,"headers":{"A":"b"}}"#),
            ContentsObject::default()
        );
        // The header fields of a request for a URL, sorted by nothing but
        // the manifest.
        let headers = contents(r#"{"url":"https://example.com/x","httpHeaders":{"X-Foo":"bar","Authorization":"t"}}"#);
        let listed: Vec<(&str, &str)> = headers.http_headers().collect();
        assert_eq!(listed, [("X-Foo", "bar"), ("Authorization", "t")]);
        let headers = contents(r#"{"url":"https://example.com/x","httpHeaders":{"A":null,"B":"c","b":null}}"#);
        let listed: Vec<(&str, &str)> = headers.http_headers().collect();
        assert_eq!(listed, [("B", "c")]);
        // Without a header field they are there all the same, and need a
        // URL as well.
        for empty in [r#"{}"#, r#"{"A":null}"#] {
            let text = format!(r#"{{"url":"https://example.com/x","httpHeaders":{}}}"#, empty);
            assert_eq!(contents(&text).http_headers().count(), 0, "{}", text);
        }
        for refused_headers in [
            r#"{"file":"y","httpHeaders":{"A":"b"}}"#,
            r#"{"file":"y","httpHeaders":{}}"#,
            r#"{"httpHeaders":{"A":null}}"#,
            r#"{"url":"https://example.com/x","httpHeaders":{"A b":"c"}}"#,
            r#"{"url":"https://example.com/x","httpHeaders":{"":"c"}}"#,
            r#"{"url":"https://example.com/x","httpHeaders":{"A":"b\nc"}}"#,
            r#"{"url":"https://example.com/x","httpHeaders":{"A":"b","a":"c"}}"#,
            r#"{"url":"https://example.com/x","httpHeaders":{"A":1}}"#,
            r#"{"url":"https://example.com/x","httpHeaders":[]}"#,
        ] {
            let e = refused(&format!(r#"{{"name":"x","contents":[{}]}}"#, refused_headers));
            assert_eq!(
                e.kind(),
                ErrorKind::Manifest(ManifestProblem::InvalidContents),
                "{}",
                refused_headers
            );
        }
        assert_eq!(
            contents(r#"{"file":"data/y.bin"}"#).file().map(FilePath::as_str),
            Some("data/y.bin")
        );
        for url in ["https://example.com/x", "http://example.com/x", "https://"] {
            assert_eq!(contents(&format!(r#"{{"url":"{}"}}"#, url)).url(), Some(url));
        }
        // Either alphabet of Base64.
        for (text, data) in [("aGVsbG8=", &b"hello"[..]), ("_-8=", &[0xff, 0xef]), ("", b"")] {
            assert_eq!(
                contents(&format!(r#"{{"literal":"{}"}}"#, text)).literal(),
                Some(data),
                "{:?}",
                text
            );
        }
        // Whitespace is not Base64, wherever it is.
        for text in [
            "aGVs bG8=",
            " aGVsbG8=",
            "aGVsbG8= ",
            r"aGVs\nbG8=",
            r"aGVsbG8=\r\n",
            " ",
        ] {
            let e = refused(&format!(r#"{{"name":"x","contents":[{{"literal":"{}"}}]}}"#, text));
            assert_eq!(
                (e.kind(), e.field()),
                (
                    ErrorKind::Manifest(ManifestProblem::InvalidContents),
                    Some(Field::Literal)
                ),
                "{:?}",
                text
            );
        }
        assert_eq!(
            contents(r#"{"file":"a","encoding":"Zstd"}"#).encoding.as_deref(),
            Some("zstd")
        );
        assert_eq!(contents(r#"{"file":"a","offset":7}"#).offset, 7);
        assert_eq!(contents(r#"{"file":"a","offset":5,"originalSize":5}"#).offset, 5);
        // As many as MAX_CONTENTS, and no more.
        let many = |n: usize| {
            format!(
                r#"{{"name":"x","contents":[{}]}}"#,
                vec![r#"{"literal":"AA=="}"#; n].join(",")
            )
        };
        assert_eq!(object(&many(MAX_CONTENTS)).contents().len(), MAX_CONTENTS);
        let e = refused(&many(MAX_CONTENTS + 1));
        assert_eq!(
            (e.kind(), e.field()),
            (
                ErrorKind::Manifest(ManifestProblem::InvalidContents),
                Some(Field::Contents)
            )
        );
        assert_eq!(e.to_string(), "manifest record 1 (x): more than 256 contents entries");
        // Too many is what is wrong, whatever is wrong with one of them,
        // unless something was wrong before them.
        let bad_one = many(MAX_CONTENTS + 1).replacen("AA==", "!", 1);
        assert_eq!(
            refused(&bad_one).to_string(),
            "manifest record 1 (x): more than 256 contents entries"
        );
        let bad_after = many(MAX_CONTENTS + 1).replacen("}]}", r#"}],"size":"x"}"#, 1);
        assert_eq!(refused(&bad_after).field(), Some(Field::Contents));
        let bad_before = many(MAX_CONTENTS + 1).replacen(r#""name":"x""#, r#""size":"x","name":"x""#, 1);
        assert_eq!(refused(&bad_before).field(), Some(Field::Size));
    }

    #[test]
    fn signature_objects() {
        let signature = |record: &str| {
            let mut m = read_whole(&sequence(&[ROOT, record, TRAILER])).unwrap_or_else(|e| panic!("{}: {}", record, e));
            m.signatures.remove(0)
        };
        let s = signature(SIGNATURE);
        assert_eq!(
            (s.mechanism.as_str(), s.key, s.data.as_deref()),
            ("pkcs7", None, Some(&[0u8, 0, 0][..]))
        );
        let s = signature(concat!(
            r#"{"data":null,"key":"ABcd01","mechanism":"openpgp","other":[1,2,1e300],"#,
            r#""mediaType":"application/vnd.uapi.16.signature"}"#
        ));
        assert_eq!(
            (s.mechanism.as_str(), s.key.as_deref(), s.data),
            ("openpgp", Some(&[0xab, 0xcd, 1][..]), None)
        );
        let s = signature(r#"{"mediaType":"application/vnd.uapi.16.signature","mechanism":"x","key":"","data":""}"#);
        assert_eq!((s.key.as_deref(), s.data.as_deref()), (Some(&[][..]), Some(&[][..])));
        // The key is hex digits and the data Base64, without whitespace.
        for (member, field) in [
            (r#""key":"AB cd01""#, Field::Key),
            (r#""key":"ABcd01\n""#, Field::Key),
            (r#""data":"AAAA AAAA""#, Field::Data),
            (r#""data":"AAAA\nAAAA""#, Field::Data),
        ] {
            let record = format!(
                r#"{{"mediaType":"application/vnd.uapi.16.signature","mechanism":"openpgp",{}}}"#,
                member
            );
            let e = read_whole(&sequence(&[ROOT, &record, TRAILER])).unwrap_err();
            assert_eq!(
                (e.kind(), e.field()),
                (ErrorKind::Manifest(ManifestProblem::InvalidSignature), Some(field)),
                "{}",
                member
            );
        }
    }

    /// What an error quotes of a manifest has its control characters
    /// escaped, so that it is no control sequence on a terminal and no line
    /// of a log of its own.
    #[test]
    fn errors_escape_what_they_quote() {
        // An escape sequence that sets the title of a terminal, and the
        // control sequence introducer of C1, which a name can have.
        let (esc, csi) = (r"\u001b]0;title\u0007\n", r"\u009b2J");
        let records = [
            format!(r#"{{"name":"a{}"}}"#, esc),
            format!(r#"{{"name":"x","type":"{}"}}"#, esc),
            format!(r#"{{"name":"x","userName":"{}"}}"#, esc),
            format!(r#"{{"name":"x","gptUuid":"{}"}}"#, esc),
            format!(r#"{{"name":"x","gptLabel":"{}"}}"#, esc),
            format!(
                r#"{{"name":"x","extendedAttributes":{{"user":{{"{}":{{"text":"v"}}}}}}}}"#,
                esc
            ),
            format!(r#"{{"name":"x","extendedAttributes":{{"user":{{"a{}":5}}}}}}"#, csi),
            format!(r#"{{"name":"x","contents":[{{"file":"{}"}}]}}"#, esc),
            format!(r#"{{"name":"x","contents":[{{"url":"{}"}}]}}"#, esc),
            format!(
                r#"{{"name":"x","contents":[{{"url":"https://x","httpHeaders":{{"{}":5}}}}]}}"#,
                esc
            ),
            format!(
                r#"{{"name":"x","contents":[{{"url":"https://x","httpHeaders":{{"{}":"b"}}}}]}}"#,
                esc
            ),
            format!(r#"{{"name":"x{}","type":"fifo","size":1}}"#, csi),
        ];
        let mut errors: Vec<Error> = records.iter().map(|record| refused(record)).collect();
        let root = |field: &str| format!(r#"{{"mediaType":"application/vnd.uapi.16.manifest",{}}}"#, field);
        for root in [
            root(&format!(r#""fatSerial":"{}""#, esc)),
            root(&format!(r#""features":["{0}","{0}"]"#, esc)),
            root(&format!(r#""fsLabel":"{}""#, esc)),
        ] {
            errors.push(RecordDecoder::root(&root).unwrap_err());
        }
        let ordered = root(r#""order":"codepoint""#);
        for records in [
            [format!(r#"{{"name":"b{}"}}"#, csi), r#"{"name":"a"}"#.to_string()],
            [
                format!(r#"{{"name":"d{}","type":"dir"}}"#, csi),
                format!(r#"{{"name":"e{}/x"}}"#, csi),
            ],
        ] {
            let bytes = sequence(&[&ordered, &records[0], &records[1], TRAILER]);
            errors.push(read_whole(&bytes).unwrap_err());
        }
        for e in errors {
            let message = e.to_string();
            assert!(!message.contains(char::is_control), "{:?}", message);
            assert!(
                message.contains(r"\u{1b}") || message.contains(r"\u{9b}"),
                "{:?}",
                message
            );
        }
        // A mechanism can have any of them but NUL, and no error quotes
        // it, nor a key or data that is not hex or Base64.
        for members in [
            format!(r#""mechanism":"{}","data":5"#, esc),
            format!(r#""mechanism":"{0}","key":"{0}""#, esc),
            format!(r#""mechanism":"{0}","data":"{0}""#, esc),
        ] {
            let record = format!(r#"{{"mediaType":"application/vnd.uapi.16.signature",{}}}"#, members);
            let message = read_whole(&sequence(&[ROOT, &record, TRAILER]))
                .unwrap_err()
                .to_string();
            assert!(!message.contains(char::is_control), "{:?}", message);
            assert!(!message.contains("title"), "{:?}", message);
        }
    }

    /// The fields of the kind of object `field` is a field of.
    fn fields_of(field: Field) -> &'static [Field] {
        match field {
            Field::Name
            | Field::MediaType
            | Field::Type
            | Field::Size
            | Field::Mode
            | Field::Uid
            | Field::Gid
            | Field::UserName
            | Field::GroupName
            | Field::Major
            | Field::Minor
            | Field::MtimeNsec
            | Field::InodeToken
            | Field::ExtendedAttributes
            | Field::GptLabel
            | Field::GptUuid
            | Field::GptTypeUuid
            | Field::GptDiskUuid
            | Field::GptFlags
            | Field::GptFlagNoAuto
            | Field::GptFlagGrowFileSystem
            | Field::ReadOnly
            | Field::FlagHidden
            | Field::FlagSystem
            | Field::FlagArchive
            | Field::FlagAppendOnly
            | Field::FlagImmutable
            | Field::FlagNoAtime
            | Field::FlagNoCow
            | Field::FlagNoDump
            | Field::FatSerial
            | Field::FsUuid
            | Field::FsLabel
            | Field::Order
            | Field::Complete
            | Field::Features
            | Field::Contents
            | Field::Sha256
            | Field::ValidSinceUsec
            | Field::ValidUntilUsec
            | Field::Validity => &FieldTable::FILE_OBJECT,
            Field::File
            | Field::Url
            | Field::Literal
            | Field::Encoding
            | Field::EncodedSize
            | Field::EncodedSha256
            | Field::OriginalSize
            | Field::OriginalSha256
            | Field::Offset
            | Field::HttpHeaders => &FieldTable::CONTENTS_OBJECT,
            Field::Text | Field::Base64 => &FieldTable::XATTR_VALUE,
            Field::Mechanism | Field::Key | Field::Data => &FieldTable::SIGNATURE_OBJECT,
        }
    }

    /// Every field is read by the name it is written with, the one of
    /// [`Field::as_str`], in the objects it is a field of. Every name sorts
    /// before every extension name, which a writer relies on to write the
    /// extension fields last.
    #[test]
    fn fields_are_read_by_their_names() {
        let tables = [
            &FieldTable::FILE_OBJECT,
            &FieldTable::CONTENTS_OBJECT,
            &FieldTable::XATTR_VALUE,
            &FieldTable::SIGNATURE_OBJECT,
        ];
        let mut names = HashSet::new();
        for table in tables {
            for (place, &field) in table.iter().enumerate() {
                assert_eq!(table.find(field.as_str()), Some((place, field)), "{}", field);
                assert_eq!(fields_of(field), &table[..], "{}", field);
                assert!(names.insert(field.as_str()), "{}", field);
                assert!(
                    field.as_str() < "xA" && !ExtensionName::is_extension_name(field.as_str()),
                    "{}",
                    field
                );
            }
            assert_eq!(table.find("xUnknown"), None);
        }
        // Data is the last of the fields.
        assert_eq!(names.len(), Field::Data as usize + 1);
    }

    /// A key twice in an object is refused right behind the second one,
    /// whether it names a field of the object or not, and however it is
    /// written.
    #[test]
    fn keys_twice() {
        let records = [
            // A field of a file object, also one written with an escape.
            (r#"{"name":"x","size":1,"size":2}"#, r#""size""#),
            (r#"{"name":"x","s\u0069ze":1,"size":2}"#, r#""size""#),
            // A key that is no field of the object, and an extension field,
            // between fields.
            (r#"{"name":"x","yA":1,"size":1,"yA":2}"#, r#""yA""#),
            (r#"{"name":"x","xA":1,"size":1,"xA":2}"#, r#""xA""#),
            // The name of a field as a key of a value that is passed over,
            // and of the value of an extension field.
            (r#"{"name":"x","yB":{"name":1,"name":2}}"#, r#""name""#),
            (r#"{"name":"x","xB":{"name":1,"name":2}}"#, r#""name""#),
            // A field of a contents object, a key that is none, and an
            // extension field.
            (r#"{"name":"x","contents":[{"file":"a","file":"b"}]}"#, r#""file""#),
            (r#"{"name":"x","contents":[{"file":"a","yC":1,"yC":2}]}"#, r#""yC""#),
            (r#"{"name":"x","contents":[{"file":"a","xC":1,"xC":2}]}"#, r#""xC""#),
            // Names: of a namespace, of an extended attribute and of an HTTP
            // header field.
            (
                r#"{"name":"x","extendedAttributes":{"user":{},"user":{}}}"#,
                r#""user""#,
            ),
            (
                r#"{"name":"x","extendedAttributes":{"user":{"a":{"text":"1"},"a":{"text":"2"}}}}"#,
                r#""a""#,
            ),
            (
                r#"{"name":"x","contents":[{"url":"https://x","httpHeaders":{"A":"1","A":"2"}}]}"#,
                r#""A""#,
            ),
            // A field of the value of an extended attribute.
            (
                r#"{"name":"x","extendedAttributes":{"user":{"a":{"text":"1","text":"2"}}}}"#,
                r#""text""#,
            ),
            // A field of a signature object.
            (
                r#"{"mediaType":"application/vnd.uapi.16.signature","mechanism":"a","mechanism":"b"}"#,
                r#""mechanism""#,
            ),
            // What follows the second key is not read: whitespace, the colon
            // and the value.
            (r#"{"name":"x","size":1,"size" :[}"#, r#""size""#),
            ("{\"name\":\"x\",\"xA\":1,\"xA\"\n\t2}", r#""xA""#),
            (r#"{"name":"x","yB":{"a":1,"a" :}}"#, r#""a""#),
        ];
        let root = r#"{"mediaType":"application/vnd.uapi.16.manifest","order":"codepoint","order":"codepoint"}"#;
        let errors = records
            .iter()
            .map(|&(record, key)| (record, key, refused(record)))
            .chain([(root, r#""order""#, RecordDecoder::root(root).unwrap_err())]);
        for (record, key, e) in errors {
            assert_eq!(
                e.kind(),
                ErrorKind::Manifest(ManifestProblem::DuplicateKey),
                "{}",
                record
            );
            let behind = record.rfind(key).unwrap() + key.len();
            let message = format!("has a key twice in an object: duplicate key at byte {}", behind);
            assert!(e.to_string().ends_with(&message), "{}: {}", record, e);
        }
    }

    /// A key twice in an object, and a key with a noncharacter or NUL in
    /// it, also one that has the form of an extension name, is refused right
    /// behind the key, whatever follows it: the colon and the value, a comma,
    /// or the end of the object, right away or after whitespace. That holds
    /// for the fields of an object, for a value the reader passes over, and
    /// for the names of extended attributes and of HTTP header fields.
    #[test]
    fn refuses_a_key_right_behind_it() {
        // What comes in front of the key, with a member whose key is the
        // one that comes twice, and what closes the objects around the one
        // the key is in.
        let places = [
            (r#"{"name":"x","#, r#""name""#, ""),
            (r#"{"name":"x","yA":{"b":1,"#, r#""b""#, "}"),
            (
                r#"{"name":"x","extendedAttributes":{"user":{"b":{"text":"1"},"#,
                r#""b""#,
                "}}",
            ),
            (
                r#"{"name":"x","contents":[{"url":"https://x","httpHeaders":{"B":"1","#,
                r#""B""#,
                "}}]}",
            ),
        ];
        let followers = [":1}", " :1}", r#","c":1}"#, "}", " \n }"];
        let invalid = ManifestProblem::InvalidString;
        for (front, twice, behind) in places {
            let keys = [
                (twice, ManifestProblem::DuplicateKey, "duplicate key"),
                (r#""\uFDD0""#, invalid, "noncharacter in string"),
                (r#""a\u0000""#, invalid, "NUL in string"),
                (r#""xA\uFFFF""#, invalid, "noncharacter in string"),
                ("\"xA\u{fdd0}\"", invalid, "noncharacter in string"),
                (r#""xA\u0000""#, invalid, "NUL in string"),
            ];
            for (key, problem, message) in keys {
                for follower in followers {
                    let record = format!("{}{}{}{}", front, key, follower, behind);
                    let e = refused(&record);
                    assert_eq!(e.kind(), ErrorKind::Manifest(problem), "{}", record);
                    let at = format!("{} at byte {}", message, front.len() + key.len());
                    assert!(e.to_string().ends_with(&at), "{}: {}", record, e);
                }
            }
        }
    }

    /// tests/refused.jsonl holds manifests a reader refuses, one to a line:
    /// its records, the problem by the name [`ManifestProblem::as_str`] gives
    /// it, the number of the record and the name of the object the error is
    /// about, the field, and what the error says. The test holds the reader to
    /// all of it.
    #[test]
    fn refuses_what_the_vectors_refuse() {
        let vectors = include_str!("tests/refused.jsonl");
        let mut problems = HashSet::new();
        for line in vectors.lines() {
            let vector: serde_json::Value = serde_json::from_str(line).unwrap();
            let [records, problem, record_number, name, field, message] = vector.as_array().unwrap().as_slice() else {
                panic!("{}", line);
            };
            let records: Vec<&str> = records
                .as_array()
                .unwrap()
                .iter()
                .map(|record| match record.as_str().unwrap() {
                    "@root" => ROOT,
                    "@trailer" => TRAILER,
                    "@signature" => SIGNATURE,
                    record => record,
                })
                .collect();
            let e = match read_whole(&sequence(&records)) {
                Ok(_) => panic!("{} was taken", line),
                Err(e) => e,
            };
            let ErrorKind::Manifest(found) = e.kind() else {
                panic!("{}: {:?}", line, e);
            };
            assert_eq!(Some(found.as_str()), problem.as_str(), "{}", line);
            assert_eq!(e.record_number(), record_number.as_u64(), "{}", line);
            assert_eq!(e.name(), name.as_str(), "{}", line);
            assert_eq!(e.field().map(Field::as_str), field.as_str(), "{}", line);
            assert_eq!(Some(e.to_string().as_str()), message.as_str(), "{}", line);
            // An invalid name breaks the rule that Name::new() gives, and
            // so does an invalid contents file reference. Nothing else is
            // about a name.
            if found == ManifestProblem::InvalidName {
                assert_eq!(e.name_problem(), Name::new(e.name().unwrap()).err(), "{}", line);
            } else {
                let file_reference = found == ManifestProblem::InvalidContents && e.field() == Some(Field::File);
                assert_eq!(e.name_problem().is_some(), file_reference, "{}", line);
            }
            let others = (e.hardlink_name(), e.raw_name(), e.feature());
            assert_eq!(others, (None, None, None), "{}", line);
            problems.insert(found);
        }
        // Every problem a manifest can have is among them, but those of
        // bytes that are not UTF-8, that come before the first record
        // separator or that make a record too large, which error.rs's
        // problem_names test pins. A NUL byte in a record is a NUL
        // character in the string a vector gives the record in.
        let elsewhere = [
            ManifestProblem::NotUtf8,
            ManifestProblem::NoRecordSeparator,
            ManifestProblem::RecordTooLarge,
        ];
        for problem in ManifestProblem::ALL
            .iter()
            .copied()
            .filter(|problem| !elsewhere.contains(problem))
        {
            assert!(problems.contains(&problem), "{:?}", problem);
        }
    }

    /// A key is refused for its case only where it equals a key that the
    /// specification defines for its own object when ASCII letters are
    /// compared without regard to case, see tests/refused.jsonl. Any other
    /// key is passed over like a key the reader doesn't know: one that
    /// differs from a field by more than case, one that only differs by
    /// case from a field of another kind of object, and keys that are data:
    /// the names of extended attributes and of HTTP header fields, and the
    /// keys in the value of an extension field and of a namespace other
    /// than `user`, which is passed over whole.
    #[test]
    fn case_variants_of_no_field_of_their_object() {
        let o = object(concat!(
            r#"{"name":"x","sizes":3,"si ze":3,"Size~":3,"Encoding":4,"Mechanism":5,"#,
            r#""contents":[{"Size":6,"url":"https://example.com/x","#,
            r#""httpHeaders":{"Url":"a","FILE":"b"}}],"#,
            r#""extendedAttributes":{"user":{"Text":{"text":"c"},"BASE64":{"base64":"AA=="}},"#,
            r#""security":{"a":{"TEXT":"d","Base64":"AA=="}},"a b":{},"~":{}},"#,
            r#""xA":{"Size":7,"MediaType":8}}"#
        ));
        assert_eq!(o.size(), None);
        let contents = o.contents();
        assert_eq!(contents.len(), 1);
        assert_eq!(contents[0].url(), Some("https://example.com/x"));
        assert_eq!(
            contents[0].http_headers().collect::<Vec<_>>(),
            [("Url", "a"), ("FILE", "b")]
        );
        let xattrs: Vec<(&str, &[u8])> = o.inode().user_xattrs().unwrap().collect();
        assert_eq!(xattrs, [("BASE64", &b"\0"[..]), ("Text", b"c")]);
        assert_eq!(texts(o.extensions()), [("xA", r#"{"Size":7,"MediaType":8}"#)]);
        // A signature object has no field of a file object, and a trailer
        // and an object of another media type have none but their media
        // type.
        let signature = r#"{"mediaType":"application/vnd.uapi.16.signature","mechanism":"pkcs7","Size":1,"Name":2}"#;
        let decoded = RecordDecoder::record(signature, 1);
        assert!(matches!(decoded, Ok(DecodedObject::Signature(_))), "{}", signature);
        let trailer = r#"{"mediaType":"application/vnd.uapi.16.trailer","Name":1,"Mechanism":2}"#;
        assert!(matches!(RecordDecoder::record(trailer, 1), Ok(DecodedObject::Trailer)));
        let other = r#"{"mediaType":"application/x-other","Name":1,"Data":2}"#;
        assert!(matches!(RecordDecoder::record(other, 1), Ok(DecodedObject::Other)));
    }

    /// A writer writes the keys the specification defines as it spells
    /// them, and an extension name for any other key, which starts with an
    /// x and an ASCII capital letter. No key the specification defines
    /// starts with an x in either case, so no extension name differs from
    /// one by case alone, and no writer writes a key that a reader refuses
    /// for its case. The tables and `user` together have every key that
    /// the reader knows.
    #[test]
    fn no_extension_name_is_a_case_variant() {
        let tables = [
            &FieldTable::FILE_OBJECT,
            &FieldTable::CONTENTS_OBJECT,
            &FieldTable::XATTR_VALUE,
            &FieldTable::SIGNATURE_OBJECT,
        ];
        let defined = tables.iter().flat_map(|table| table.iter().map(|field| field.as_str()));
        for name in defined.chain([USER_NAMESPACE]) {
            assert!(!name.starts_with(['x', 'X']), "{}", name);
            let mut capital = name.to_owned();
            capital[..1].make_ascii_uppercase();
            for key in [name.to_ascii_uppercase(), capital] {
                assert!(ExtensionName::new(key.as_str()).is_err(), "{}", key);
            }
        }
    }

    /// A key that is not printable ASCII is refused only in an object that
    /// the specification defines keys for, see tests/refused.jsonl. Where
    /// keys are data, it is taken: in the value of an extension field and
    /// of a key that is passed over, such as a namespace other than `user`,
    /// and in an object below a signature object, the trailer and an object
    /// of another media type, none of which has a field whose value is such
    /// an object. The name of an extended attribute may hold characters
    /// beyond ASCII. Neither it nor the name of an HTTP header field may
    /// hold a control character, by rules of their own.
    #[test]
    fn unprintable_keys_where_keys_are_data() {
        let o = object(concat!(
            r#"{"name":"x","extendedAttributes":{"user":{"\u00e9t\u00e9":{"text":"c"},"\u017fize":{"text":"d"}},"#,
            r#""security":{"a":{"TEXT":"x","\u00e9":1,"\u0001":2}}},"#,
            r#""xA":{"\u017fize":7,"\u00e9":{"\u212aey":8},"\u0001":9,"\u001f\u007f":10},"#,
            r#""yA":{"\u00e9":11,"\u0001":12}}"#
        ));
        let xattrs: Vec<(&str, &[u8])> = o.inode().user_xattrs().unwrap().collect();
        assert_eq!(xattrs, [("\u{e9}t\u{e9}", &b"c"[..]), ("\u{17f}ize", b"d")]);
        assert_eq!(
            texts(o.extensions()),
            [(
                "xA",
                r#"{"\u017fize":7,"\u00e9":{"\u212aey":8},"\u0001":9,"\u001f\u007f":10}"#
            )]
        );
        for (record, problem) in [
            (
                r#"{"name":"x","extendedAttributes":{"user":{"a\u0001":{"text":"c"}}}}"#,
                ManifestProblem::InvalidExtendedAttributes,
            ),
            (
                r#"{"name":"x","contents":[{"url":"https://x","httpHeaders":{"A\u007f":"b"}}]}"#,
                ManifestProblem::InvalidContents,
            ),
        ] {
            assert_eq!(refused(record).kind(), ErrorKind::Manifest(problem), "{}", record);
        }
        let below = concat!(
            r#""contents":[{"\u00e9":1,"\u0001":2}],"extendedAttributes":{"\u00e9":{},"\u007f":{}},"#,
            r#""yA":{"\u00e9":3,"\u001f":4}"#
        );
        for (media_type, read) in [
            (SIGNATURE_MEDIA_TYPE, "signature"),
            (TRAILER_MEDIA_TYPE, "trailer"),
            ("application/x-other", "other"),
        ] {
            let record = format!(r#"{{"mediaType":"{}","mechanism":"pkcs7",{}}}"#, media_type, below);
            let decoded = match RecordDecoder::record(&record, 1) {
                Ok(DecodedObject::Signature(_)) => "signature",
                Ok(DecodedObject::Trailer) => "trailer",
                Ok(DecodedObject::Other) => "other",
                _ => "refused",
            };
            assert_eq!(decoded, read, "{}", record);
        }
    }

    /// The extension fields of `fields`, by their names, with their text.
    fn texts<'a>(fields: impl Iterator<Item = (&'a ExtensionName, &'a ExtensionValue)>) -> Vec<(&'a str, &'a str)> {
        fields.map(|(name, value)| (name.as_str(), value.as_str())).collect()
    }

    /// A file object, the root, a contents object and a signature object
    /// keep their extension fields, with the values as the record has them
    /// but for the whitespace between their tokens. A field that is null is
    /// not there. Other fields this crate does not know are passed over, and
    /// so are the extension fields of the trailer and of an object of
    /// another media type.
    #[test]
    fn keeps_extension_fields() {
        let o = object(concat!(
            r#"{"name":"x","xB": [ 1.0 , "\u00e9" ] ,"other":1,"xA":{"b":null},"xNull":null,"#,
            r#""x\u0041cme":true,"x_A":1,"xa":2,"X":3,"xA ":4,"xA~":5}"#
        ));
        assert_eq!(
            texts(o.extensions()),
            [
                ("xA", r#"{"b":null}"#),
                ("xA ", "4"),
                ("xAcme", "true"),
                ("xA~", "5"),
                ("xB", r#"[1.0,"\u00e9"]"#)
            ]
        );
        let o = object(concat!(
            r#"{"name":"x","contents":[{"file":"a","xC":{ "d" : 1 }},{"#,
            r#""url":"https://example.com/x","xD":"\n","xE":null},{}],"xF":0}"#
        ));
        assert_eq!(texts(o.extensions()), [("xF", "0")]);
        let contents: Vec<Vec<(&str, &str)>> = o.contents().iter().map(|c| texts(c.extensions())).collect();
        assert_eq!(contents, [vec![("xC", r#"{"d":1}"#)], vec![("xD", r#""\n""#)], vec![]]);
        let root = RecordDecoder::root(r#"{"mediaType":"application/vnd.uapi.16.manifest","xRoot":[{}],"xNo":null}"#);
        let root = root.unwrap();
        assert_eq!(texts(root.extensions()), [("xRoot", "[{}]")]);
        let signature = concat!(
            r#"{"mediaType":"application/vnd.uapi.16.signature","mechanism":"pkcs7","#,
            r#""xSig":{"k":"v"},"xNo":null,"other":[]}"#
        );
        let trailer = r#"{"mediaType":"application/vnd.uapi.16.trailer","xT":{"k":1}}"#;
        let other = r#"{"mediaType":"application/x-other","xO":1}"#;
        let whole = read_whole(&sequence(&[ROOT, other, signature, trailer])).unwrap();
        assert_eq!(texts(whole.signatures[0].extensions()), [("xSig", r#"{"k":"v"}"#)]);
        assert!(matches!(RecordDecoder::record(other, 1), Ok(DecodedObject::Other)));
        assert!(matches!(RecordDecoder::record(trailer, 1), Ok(DecodedObject::Trailer)));
    }

    /// Values a reader made compare as those of ExtensionValue::parse(): by
    /// the equivalence of the specification, which their hashes agree with.
    /// Each keeps its text but for the whitespace between its tokens.
    #[test]
    fn extension_values_compare_as_values() {
        let read = |value: &str| {
            let object = object(&format!(r#"{{"name":"x","xA":{}}}"#, value));
            object.extension_value("xA").cloned().unwrap()
        };
        for (one, other, equivalent) in equivalent_values() {
            let parsed = ExtensionValue::parse(&one).unwrap();
            let (one_read, other_read) = (read(&one), read(&other));
            assert_eq!((one_read.as_str(), &one_read), (parsed.as_str(), &parsed), "{}", one);
            assert_eq!(one_read == other_read, equivalent, "{} {}", one, other);
            let set: HashSet<ExtensionValue> = [one_read, other_read].into();
            assert_eq!(set.len() == 1, equivalent, "{} {}", one, other);
        }
        assert_eq!(
            object(r#"{"name":"x","xA":{"a":1,"b":2}}"#),
            object(r#"{"name":"x","xA":{"b":2.0,"a":1,"c":null}}"#)
        );
        assert_eq!(read(" [ 1.0 ,\n{ } ] ").as_str(), "[1.0,{}]");
    }

    /// The value of an extension field has at most 124 arrays and objects
    /// inside each other on every object that keeps it, also where
    /// serde_json reads more in the record. One that has more fails the
    /// record at the first of them that is one too many, as serde_json says
    /// of a record that is too deep for it. A field that is no extension
    /// field reads as deep as before, and so does an extension field of the
    /// trailer and of an object of another media type.
    #[test]
    fn depth_of_extension_fields() {
        let nested = |depth: usize| format!("{}1{}", "[".repeat(depth), "]".repeat(depth));
        // Where the first array of the field `key` is one too many in
        // `record`, at `depth`.
        let too_deep = |record: &str, key: &str, depth: usize| {
            let value = record.find(&format!("\"{}\":", key)).unwrap() + key.len() + 3;
            format!(
                "the record is not valid JSON: recursion limit exceeded at byte {}",
                value + depth - 1
            )
        };
        let refused_for = |e: Error, record: &str, key: &str, depth: usize| {
            assert_eq!(e.kind(), ErrorKind::Manifest(ManifestProblem::NotJson), "{}", e);
            assert!(e.to_string().ends_with(&too_deep(record, key, depth)), "{}", e);
        };
        let file = |key: &str, depth: usize| format!(r#"{{"name":"x","{}":{}}}"#, key, nested(depth));
        let root = |key: &str, depth: usize| {
            format!(
                r#"{{"mediaType":"application/vnd.uapi.16.manifest","{}":{}}}"#,
                key,
                nested(depth)
            )
        };
        let contents =
            |key: &str, depth: usize| format!(r#"{{"name":"x","contents":[{{"{}":{}}}]}}"#, key, nested(depth));
        let signature = |key: &str, depth: usize| {
            format!(
                r#"{{"mediaType":"application/vnd.uapi.16.signature","mechanism":"pkcs7","{}":{}}}"#,
                key,
                nested(depth)
            )
        };
        for depth in [MAX_DEPTH - 1, MAX_DEPTH] {
            assert!(object(&file("xA", depth)).extension_value("xA").is_some());
            assert!(RecordDecoder::root(&root("xA", depth))
                .unwrap()
                .extension_value("xA")
                .is_some());
            assert!(object(&contents("xA", depth)).contents()[0]
                .extension_value("xA")
                .is_some());
            let whole = read_whole(&sequence(&[ROOT, &signature("xA", depth), TRAILER])).unwrap();
            assert!(whole.signatures[0].extension_value("xA").is_some());
        }
        // A field of a file object, of the root and of a signature object
        // that serde_json reads, 125 and 126 deep, is refused as an
        // extension field and passed over as any other field.
        for depth in [MAX_DEPTH + 1, MAX_NESTING - 1] {
            let record = file("xA", depth);
            refused_for(refused(&record), &record, "xA", MAX_DEPTH + 1);
            assert_eq!(object(&file("yA", depth)).extensions().len(), 0);
            let record = root("xA", depth);
            refused_for(RecordDecoder::root(&record).unwrap_err(), &record, "xA", MAX_DEPTH + 1);
            RecordDecoder::root(&root("yA", depth)).unwrap();
            let record = signature("xA", depth);
            let e = read_whole(&sequence(&[ROOT, &record, TRAILER])).unwrap_err();
            refused_for(e, &record, "xA", MAX_DEPTH + 1);
            read_whole(&sequence(&[ROOT, &signature("yA", depth), TRAILER])).unwrap();
        }
        // One deeper than serde_json reads is refused where it is refused
        // for any field: at its 127th array, the 128th of the record.
        for key in ["xA", "yA"] {
            let record = file(key, MAX_NESTING);
            refused_for(refused(&record), &record, key, MAX_NESTING);
        }
        // A contents object is three deep, so serde_json reads no more than
        // 124 in a field of it either.
        for key in ["xA", "yA"] {
            let record = contents(key, MAX_DEPTH + 1);
            refused_for(refused(&record), &record, key, MAX_DEPTH + 1);
        }
        // The trailer and an object of another media type keep no extension
        // fields, and read them as any other field.
        for depth in [MAX_DEPTH + 1, MAX_NESTING - 1] {
            let trailer = format!(
                r#"{{"mediaType":"application/vnd.uapi.16.trailer","xA":{}}}"#,
                nested(depth)
            );
            let other = format!(r#"{{"mediaType":"application/x-other","xA":{}}}"#, nested(depth));
            read_whole(&sequence(&[ROOT, &other, &trailer])).unwrap();
        }
        let trailer = format!(
            r#"{{"mediaType":"application/vnd.uapi.16.trailer","xA":{}}}"#,
            nested(MAX_NESTING)
        );
        let e = RecordDecoder::record(&trailer, 1).err().unwrap();
        refused_for(e, &trailer, "xA", MAX_NESTING);
    }

    /// Arrays and objects are counted in the text of an extension field, so
    /// a number is none of them, whatever serde_json hands the reader for
    /// it: 1.5 in the innermost of 124 arrays reads on a contents object.
    #[test]
    fn numbers_add_no_depth_to_contents_objects() {
        let value = format!("{}1.5{}", "[".repeat(MAX_DEPTH), "]".repeat(MAX_DEPTH));
        let o = object(&format!(r#"{{"name":"x","contents":[{{"xA":{}}}]}}"#, value));
        let kept = o.contents()[0].extension_value("xA").map(ExtensionValue::as_str);
        assert_eq!(kept, Some(value.as_str()));
    }

    /// The same goes for the trailer, whose extension fields read as deep as
    /// any field the reader does not know: 1.5 in the innermost of 126
    /// arrays reads.
    #[test]
    fn numbers_add_no_depth_to_the_trailer() {
        let depth = MAX_NESTING - 1;
        let trailer = format!(
            r#"{{"mediaType":"application/vnd.uapi.16.trailer","xA":{}1.5{}}}"#,
            "[".repeat(depth),
            "]".repeat(depth)
        );
        read_whole(&sequence(&[ROOT, &trailer])).unwrap();
    }

    /// A number beyond the range of a double fails the record of an
    /// extension field with "number out of range", where serde_json gives up
    /// on it in any other field: at its last byte, or at the digit that takes
    /// a positive exponent beyond an i32. It does so with arbitrary_precision
    /// as well, which takes any number. A number that rounds into the range
    /// or down to 0 reads.
    #[test]
    fn range_of_extension_fields() {
        let nines = "9".repeat(309);
        let places = [
            (r#"{"name":"x","#, "}"),
            (r#"{"name":"x","contents":[{"file":"a","#, "}]}"),
            (
                r#"{"mediaType":"application/vnd.uapi.16.signature","mechanism":"a","#,
                "}",
            ),
            (r#"{"mediaType":"application/vnd.uapi.16.trailer","#, "}"),
        ];
        // Each value with the byte of it where the reader gives up.
        for (value, at) in [
            ("1e400", 4),
            ("-1.5E+400", 8),
            (r#"[1,{"a":-1e400}]"#, 13),
            ("1e99999999999999999999", 11),
            ("[0.0000000001e2147483647,1]", 23),
            (&nines, 308),
        ] {
            for (front, behind) in places {
                let record = format!(r#"{}"xA":{}{}"#, front, value, behind);
                let e = refused(&record);
                assert_eq!(e.kind(), ErrorKind::Manifest(ManifestProblem::NotJson), "{}", e);
                let byte = front.len() + r#""xA":"#.len() + at;
                let expected = format!("the record is not valid JSON: number out of range at byte {}", byte);
                assert!(e.to_string().ends_with(&expected), "{}: {}", record, e);
            }
        }
        for value in [
            "1.7976931348623157e308",
            "1e-400",
            "0e99999999999999999999",
            &"9".repeat(308),
        ] {
            let o = object(&format!(r#"{{"name":"x","xA":{}}}"#, value));
            assert_eq!(o.extension_value("xA").map(ExtensionValue::as_str), Some(value));
        }
    }

    /// What is wrong in the value of an extension field is found where it
    /// is in the record, as in any field the reader passes over: a record
    /// with the same value in a field that is no extension field fails the
    /// same way. serde_json reads the text of an extension field first, so
    /// a value that is no JSON fails for that, wherever it breaks a rule.
    #[test]
    fn errors_in_extension_fields() {
        let nested = format!("{}1{}", "[".repeat(MAX_NESTING), "]".repeat(MAX_NESTING));
        let values = [
            r#"{"a":1,"a":2}"#,
            "{\n  \"a\": 1,\n  \"\\u0061\": 2\n}",
            r#"["\u0000"]"#,
            "[\"\u{fdd0}\"]",
            r#"{"b":[1,{"c":"\uffff"}]}"#,
            r#"{"\uffff":1}"#,
            r#""\ud800""#,
            "1e400",
            "[1,-1e400]",
            &nested,
        ];
        let places = [
            (r#"{"name":"x","#, "}"),
            (r#"{"name":"x","contents":[{"file":"a","#, "}]}"),
            (
                r#"{"mediaType":"application/vnd.uapi.16.signature","mechanism":"a","#,
                "}",
            ),
        ];
        for value in values {
            for (front, behind) in places {
                let extension = refused(&format!(r#"{}"xA":{}{}"#, front, value, behind));
                let other = refused(&format!(r#"{}"yA":{}{}"#, front, value, behind));
                assert_eq!(
                    (extension.kind(), extension.to_string()),
                    (other.kind(), other.to_string()),
                    "{}",
                    value
                );
            }
        }
        // The first fault of a record is the one it is refused for.
        let e = refused(r#"{"name":"x","xA":{"a":1,"a":2},"size":"x","yB":"\u0000"}"#);
        assert_eq!(e.kind(), ErrorKind::Manifest(ManifestProblem::DuplicateKey));
        let e = refused(r#"{"name":"x","yB":"\u0000","xA":{"a":1,"a":2}}"#);
        assert_eq!(e.kind(), ErrorKind::Manifest(ManifestProblem::InvalidString));
        // A key twice in a value that is no JSON either.
        let e = refused(r#"{"name":"x","xA":{"a":1,"a":}}"#);
        assert!(
            e.to_string().ends_with("is not valid JSON: expected value at byte 28"),
            "{}",
            e
        );
        let e = refused(r#"{"name":"x","yA":{"a":1,"a":}}"#);
        assert_eq!(e.kind(), ErrorKind::Manifest(ManifestProblem::DuplicateKey));
    }
}
