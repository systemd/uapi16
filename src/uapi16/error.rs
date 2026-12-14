// SPDX-License-Identifier: LGPL-2.1-or-later
//! The error of this crate.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io;

use crate::extension::{ExtensionNameError, ExtensionValueError};
use crate::object::FileObject;
use crate::record_decoder::Subject;
use crate::strict::{ParseError, ParseErrorKind};
use crate::{Features, NameBuf, NameError, NameProblem, MAX_CONTENTS, MAX_RECORD_SIZE};

/// What is wrong with a manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ManifestProblem {
    /// A record is not valid JSON.
    NotJson,
    /// An object of a record has a key twice, which the specification does
    /// not permit.
    DuplicateKey,
    /// A string holds what the specification does not permit in strings: a
    /// noncharacter or the NUL character, written as it is or with an
    /// escape.
    InvalidString,
    /// A record is not a JSON object.
    NotObject,
    /// A record is not UTF-8.
    NotUtf8,
    /// A record contains a NUL byte.
    NulByte,
    /// A record does not start with the record separator.
    NoRecordSeparator,
    /// A record is larger than [`MAX_RECORD_SIZE`], its record separator
    /// counted. An error is never [`ErrorKind::Manifest`] of it, but
    /// [`ErrorKind::TooLarge`]: this is the rule the C API names for that
    /// kind, and for a value that a setter refuses for its size, as an
    /// invalid argument.
    RecordTooLarge,
    /// The manifest holds no object at all.
    NoObjects,
    /// The trailer object is missing.
    NoTrailer,
    /// Data follows the trailer object.
    DataAfterTrailer,
    /// A file object follows a signature object.
    FileAfterSignature,
    /// The media type is missing on the first object, is not a string, or
    /// is not the one of a manifest where it has to be.
    InvalidMediaType,
    /// The root file object has a name.
    RootHasName,
    /// The root file object is not a directory.
    RootNotDirectory,
    /// An object after the first has no name.
    NoName,
    /// A name is not one a file object can have, for one of the reasons of
    /// [`NameProblem`](crate::NameProblem).
    InvalidName,
    /// Two objects carry the same name.
    DuplicateName,
    /// A file object is out of place: it is below one that is not a
    /// directory, or it breaks tree order. In a complete manifest it does
    /// not come right after the file object of its directory: the directory
    /// is not listed, or its entries ended. In one that is not, see
    /// [`Complete`](crate::Complete), it comes after file objects below it.
    Misplaced,
    /// A file object comes after one it sorts before, in the order the
    /// manifest declares.
    OutOfOrder,
    /// A file object has a field of a feature the manifest does not list in
    /// `features`, whatever the field holds: `inodeToken` 0 and `contents`
    /// without a contents object are fields too.
    UnlistedFeature,
    /// A symbolic link has no target in a manifest that records the targets
    /// of symbolic links.
    NoTarget,
    /// An inode type the specification does not have.
    UnknownType,
    /// A field is of the wrong JSON type or shape.
    WrongFieldType,
    /// The value of a field is out of range.
    FieldOutOfRange,
    /// A field the object cannot have, whatever it holds: one its inode type
    /// does not permit, one only the root file object has on another object,
    /// or one only the other file objects have on the root file object.
    FieldNotPermitted,
    /// Two fields contradict each other.
    Contradiction,
    /// A contents object is malformed, there are more than [`MAX_CONTENTS`]
    /// of them, or a regular file has `contents` without one.
    InvalidContents,
    /// A signature object is malformed.
    InvalidSignature,
    /// The `extendedAttributes` field is malformed.
    InvalidExtendedAttributes,
    /// An object has a key that is none of the keys the specification
    /// defines for it, but equals one when ASCII letters are compared
    /// without regard to case, such as `Size` for `size`.
    FieldCase,
    /// A key of an object that the specification defines keys for is not
    /// printable ASCII, 32 to 126. These objects are the object of a
    /// record, whatever its media type, a contents object, the object of
    /// `extendedAttributes` and the value of an extended attribute.
    KeyNotPrintable,
    /// A record is empty: its record separator is followed by nothing but
    /// whitespace up to the next one, or directly by the next one.
    EmptyRecord,
    /// A file object is a directory in a manifest that lists no directory
    /// but the root, as its root declares with `complete` set to `no-dir`,
    /// see [`Complete::NoDir`](crate::Complete::NoDir).
    DirectoryNotPermitted,
}

impl ManifestProblem {
    /// Every problem, in the order of the variants. A problem added to the
    /// enum is added here too, which a test of this crate checks.
    pub const ALL: &'static [ManifestProblem] = &[
        ManifestProblem::NotJson,
        ManifestProblem::DuplicateKey,
        ManifestProblem::InvalidString,
        ManifestProblem::NotObject,
        ManifestProblem::NotUtf8,
        ManifestProblem::NulByte,
        ManifestProblem::NoRecordSeparator,
        ManifestProblem::RecordTooLarge,
        ManifestProblem::NoObjects,
        ManifestProblem::NoTrailer,
        ManifestProblem::DataAfterTrailer,
        ManifestProblem::FileAfterSignature,
        ManifestProblem::InvalidMediaType,
        ManifestProblem::RootHasName,
        ManifestProblem::RootNotDirectory,
        ManifestProblem::NoName,
        ManifestProblem::InvalidName,
        ManifestProblem::DuplicateName,
        ManifestProblem::Misplaced,
        ManifestProblem::OutOfOrder,
        ManifestProblem::UnlistedFeature,
        ManifestProblem::NoTarget,
        ManifestProblem::UnknownType,
        ManifestProblem::WrongFieldType,
        ManifestProblem::FieldOutOfRange,
        ManifestProblem::FieldNotPermitted,
        ManifestProblem::Contradiction,
        ManifestProblem::InvalidContents,
        ManifestProblem::InvalidSignature,
        ManifestProblem::InvalidExtendedAttributes,
        ManifestProblem::FieldCase,
        ManifestProblem::KeyNotPrintable,
        ManifestProblem::EmptyRecord,
        ManifestProblem::DirectoryNotPermitted,
    ];

    /// The name of the problem, such as `noTrailer`, for a caller that
    /// passes it on, in the errors of an interface for example. The names
    /// are stable and do not follow the names of the variants:
    /// [`ManifestProblem::RootHasName`] is `firstHasName`.
    pub const fn as_str(self) -> &'static str {
        match self {
            ManifestProblem::NotJson => "notJson",
            ManifestProblem::DuplicateKey => "duplicateKey",
            ManifestProblem::InvalidString => "invalidString",
            ManifestProblem::NotObject => "notObject",
            ManifestProblem::NotUtf8 => "notUtf8",
            ManifestProblem::NulByte => "nulByte",
            ManifestProblem::NoRecordSeparator => "recordSeparator",
            ManifestProblem::RecordTooLarge => "recordTooLarge",
            ManifestProblem::NoObjects => "empty",
            ManifestProblem::NoTrailer => "noTrailer",
            ManifestProblem::DataAfterTrailer => "dataAfterTrailer",
            ManifestProblem::FileAfterSignature => "fileAfterSignature",
            ManifestProblem::InvalidMediaType => "mediaType",
            ManifestProblem::RootHasName => "firstHasName",
            ManifestProblem::RootNotDirectory => "firstNotDirectory",
            ManifestProblem::NoName => "noName",
            ManifestProblem::InvalidName => "invalidName",
            ManifestProblem::DuplicateName => "duplicateName",
            ManifestProblem::Misplaced => "misplaced",
            ManifestProblem::OutOfOrder => "outOfOrder",
            ManifestProblem::UnlistedFeature => "unlistedFeature",
            ManifestProblem::NoTarget => "noTarget",
            ManifestProblem::UnknownType => "unknownType",
            ManifestProblem::WrongFieldType => "fieldType",
            ManifestProblem::FieldOutOfRange => "fieldRange",
            ManifestProblem::FieldNotPermitted => "fieldNotPermitted",
            ManifestProblem::Contradiction => "contradiction",
            ManifestProblem::InvalidContents => "contents",
            ManifestProblem::InvalidSignature => "signature",
            ManifestProblem::InvalidExtendedAttributes => "extendedAttributes",
            ManifestProblem::FieldCase => "fieldCase",
            ManifestProblem::KeyNotPrintable => "keyNotPrintable",
            ManifestProblem::EmptyRecord => "emptyRecord",
            ManifestProblem::DirectoryNotPermitted => "directoryNotPermitted",
        }
    }
}

impl fmt::Display for ManifestProblem {
    /// The name of the problem, see [`ManifestProblem::as_str`].
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What kind of error an [`Error`] is. The C API has the same kinds, one
/// for one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// Reading or writing failed. [`Error::io_error`] is the error of the
    /// system call that failed, where one did.
    Io,
    /// The name of a new manifest file is taken, see
    /// [`ManifestOptions::create_at`](crate::ManifestOptions::create_at).
    /// [`Error::io_error`] is the error of EEXIST.
    Exists,
    /// The same name was added twice, for two different files that are not
    /// both directories.
    Duplicate,
    /// A file changed while it was read. Its size, its modification time,
    /// its change time and how many names it has are compared before and
    /// after. The data of a regular file has to end at its size as well,
    /// which that of a file of procfs or sysfs does not.
    Changed,
    /// Two names of one inode do not show the same file: its type, mode,
    /// owner, device numbers, size, modification time, birth time or data
    /// differ, or one of the other fields the specification wants the names
    /// of one inode to share: the names of the owners, the extended
    /// attributes and the inode flags. [`Error::hardlink_name`] gives the
    /// name that [`Error::name`] was compared with.
    HardlinkMismatch,
    /// A file has a name that a manifest cannot hold: one that is not UTF-8,
    /// that is too long, or that has a control character or a
    /// noncharacter. [`Error::name_problem`] says which, and
    /// [`Error::raw_name`] gives the name as its directory has it.
    UnwritableName,
    /// A file that is not a directory is where a directory is needed.
    NotDirectory,
    /// A feature that was asked for cannot be read here.
    /// [`Error::feature`] gives the feature. Without a feature, the kernel
    /// is too old to tell mount points apart: statx() reports no mount ID.
    FeatureUnavailable,
    /// A call does not apply to the object it was made on, such as a
    /// target for a file object that is no symbolic link, or it was given
    /// what it does not take: the name of a new manifest file that names no
    /// file below its directory, or options with a feature of partitions,
    /// such as [`Features::GPT_LABEL`], which does not apply to a tree of
    /// files and which [`Error::feature`] gives. An [`InvalidValue`] and a
    /// [`NameError`] are this kind of error too. The C API fails such a
    /// call with -EINVAL, as an invalid argument.
    InvalidArgument,
    /// A directory is its own ancestor: a mount point below it shows it
    /// again. That can only happen when the walk crosses mount points.
    /// [`Error::name`] gives the directory below.
    Loop,
    /// A directory that files were added below was not added itself, the
    /// manifest is complete, and the features asked for give a missing field
    /// a meaning, as [`Features::READ_ONLY`] and [`Features::USER_XATTR`]
    /// do. A plain directory has none of those fields and would claim that
    /// they are cleared. [`Error::name`] gives the directory.
    MissingParent,
    /// A record is larger than [`MAX_RECORD_SIZE`], its record separator
    /// counted: one that a reader reads, or the one that a writer would
    /// write for an object, such as one with more than 4 MiB of extended
    /// attributes.
    TooLarge,
    /// The object takes nothing more: a [`Writer`](crate::Writer) whose
    /// write or tee failed, and a [`Reader`](crate::Reader) that is fed
    /// after an error ended the reading. The error says what the read or
    /// the write that failed said, and names its record and its file object
    /// where those are known.
    Ended,
    /// The manifest is malformed, or a file object is not one a manifest can
    /// hold.
    Manifest(ManifestProblem),
    /// A file object or a manifest is revoked: its `validity` is `revoked`,
    /// or that of a directory it is in.
    Revoked,
    /// The time is before the `validSinceUSec` of a file object or a
    /// manifest.
    NotYetValid,
    /// The time is not before the `validUntilUSec` of a file object or a
    /// manifest.
    Expired,
    /// The tee of the caller failed, which took the signed part of a
    /// manifest from a reader or a writer, see
    /// [`Reader::open_with_tee`](crate::Reader::open_with_tee), or its
    /// verifier, which judged a signature object, see
    /// [`SignatureVerifier`](crate::SignatureVerifier). [`Error::io_error`]
    /// is its error. The C API has it as the error of a callback.
    Callback,
    /// The manifest has no signature object that the verifier of the reader
    /// needs, see [`Reader::open_with_verifier`](crate::Reader::open_with_verifier).
    /// Or a writer that handed its signed part to a tee was to finish
    /// without a signature object, see
    /// [`SignedManifestWriter::finish_unsigned`](crate::SignedManifestWriter::finish_unsigned)
    /// and [`Writer::finish_unsigned`](crate::Writer::finish_unsigned).
    Unsigned,
    /// No signature object got the verdict
    /// [`Verdict::Verified`](crate::Verdict::Verified) that the reader
    /// needs, see [`Reader::open_with_verifier`](crate::Reader::open_with_verifier),
    /// or the verifier of a writer didn't judge a signature object so, see
    /// [`Writer::with_verifier`](crate::Writer::with_verifier).
    NotVerified,
    /// A manifest has more signature objects than a reader takes, or a
    /// writer was given more than it writes, see
    /// [`Reader::set_max_signatures`](crate::Reader::set_max_signatures).
    TooManySignatures,
}

impl ErrorKind {
    /// The name of the kind, such as `hardlinkMismatch`, and for
    /// [`ErrorKind::Manifest`] the name of its problem, see
    /// [`ManifestProblem::as_str`], for a caller that passes it on, in the
    /// errors of an interface for example. The names are stable.
    pub const fn as_str(self) -> &'static str {
        match self {
            ErrorKind::Io => "io",
            ErrorKind::Exists => "exists",
            ErrorKind::Duplicate => "duplicate",
            ErrorKind::Changed => "changed",
            ErrorKind::HardlinkMismatch => "hardlinkMismatch",
            ErrorKind::UnwritableName => "unwritableName",
            ErrorKind::NotDirectory => "notDirectory",
            ErrorKind::FeatureUnavailable => "featureUnavailable",
            ErrorKind::InvalidArgument => "invalidArgument",
            ErrorKind::Loop => "loop",
            ErrorKind::MissingParent => "missingParent",
            ErrorKind::TooLarge => "tooLarge",
            ErrorKind::Ended => "ended",
            ErrorKind::Manifest(problem) => problem.as_str(),
            ErrorKind::Revoked => "revoked",
            ErrorKind::NotYetValid => "notYetValid",
            ErrorKind::Expired => "expired",
            ErrorKind::Callback => "callback",
            ErrorKind::Unsigned => "unsigned",
            ErrorKind::NotVerified => "notVerified",
            ErrorKind::TooManySignatures => "tooManySignatures",
        }
    }
}

impl fmt::Display for ErrorKind {
    /// The name of the kind, see [`ErrorKind::as_str`].
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A field of an object of a manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Field {
    /// `name` of a file object.
    Name,
    /// `mediaType` of any object.
    MediaType,
    /// `type` of a file object.
    Type,
    /// `size` of a file object.
    Size,
    /// `mode` of a file object.
    Mode,
    /// `uid` of a file object.
    Uid,
    /// `gid` of a file object.
    Gid,
    /// `userName` of a file object.
    UserName,
    /// `groupName` of a file object.
    GroupName,
    /// `major` of a file object.
    Major,
    /// `minor` of a file object.
    Minor,
    /// `mTimeNSec` of a file object.
    MtimeNsec,
    /// `inodeToken` of a file object.
    InodeToken,
    /// `extendedAttributes` of a file object.
    ExtendedAttributes,
    /// `gptLabel` of a file object.
    GptLabel,
    /// `gptUuid` of a file object.
    GptUuid,
    /// `gptTypeUuid` of a file object.
    GptTypeUuid,
    /// `gptDiskUuid` of the root file object.
    GptDiskUuid,
    /// `gptFlags` of a file object.
    GptFlags,
    /// `gptFlagNoAuto` of a file object.
    GptFlagNoAuto,
    /// `gptFlagGrowFileSystem` of a file object.
    GptFlagGrowFileSystem,
    /// `readOnly` of a file object.
    ReadOnly,
    /// `flagHidden` of a file object.
    FlagHidden,
    /// `flagSystem` of a file object.
    FlagSystem,
    /// `flagArchive` of a file object.
    FlagArchive,
    /// `flagAppendOnly` of a file object.
    FlagAppendOnly,
    /// `flagImmutable` of a file object.
    FlagImmutable,
    /// `flagNoAtime` of a file object.
    FlagNoAtime,
    /// `flagNoCow` of a file object.
    FlagNoCow,
    /// `flagNoDump` of a file object.
    FlagNoDump,
    /// `fatSerial` of the root file object.
    FatSerial,
    /// `fsUUID` of the root file object.
    FsUuid,
    /// `fsLabel` of the root file object.
    FsLabel,
    /// `order` of the root file object.
    Order,
    /// `complete` of the root file object.
    Complete,
    /// `features` of the root file object.
    Features,
    /// `contents` of a file object.
    Contents,
    /// `sha256` of a file object.
    Sha256,
    /// `validSinceUSec` of a file object.
    ValidSinceUsec,
    /// `validUntilUSec` of a file object.
    ValidUntilUsec,
    /// `validity` of a file object.
    Validity,
    /// `file` of a contents object.
    File,
    /// `url` of a contents object.
    Url,
    /// `literal` of a contents object.
    Literal,
    /// `encoding` of a contents object.
    Encoding,
    /// `encodedSize` of a contents object.
    EncodedSize,
    /// `encodedSha256` of a contents object.
    EncodedSha256,
    /// `originalSize` of a contents object.
    OriginalSize,
    /// `originalSha256` of a contents object.
    OriginalSha256,
    /// `offset` of a contents object.
    Offset,
    /// `httpHeaders` of a contents object.
    HttpHeaders,
    /// `text` of the value of an extended attribute.
    Text,
    /// `base64` of the value of an extended attribute.
    Base64,
    /// `mechanism` of a signature object.
    Mechanism,
    /// `key` of a signature object.
    Key,
    /// `data` of a signature object.
    Data,
}

impl Field {
    /// The field as its object spells it.
    pub const fn as_str(self) -> &'static str {
        match self {
            Field::Name => "name",
            Field::MediaType => "mediaType",
            Field::Type => "type",
            Field::Size => "size",
            Field::Mode => "mode",
            Field::Uid => "uid",
            Field::Gid => "gid",
            Field::UserName => "userName",
            Field::GroupName => "groupName",
            Field::Major => "major",
            Field::Minor => "minor",
            Field::MtimeNsec => "mTimeNSec",
            Field::InodeToken => "inodeToken",
            Field::ExtendedAttributes => "extendedAttributes",
            Field::GptLabel => "gptLabel",
            Field::GptUuid => "gptUuid",
            Field::GptTypeUuid => "gptTypeUuid",
            Field::GptDiskUuid => "gptDiskUuid",
            Field::GptFlags => "gptFlags",
            Field::GptFlagNoAuto => "gptFlagNoAuto",
            Field::GptFlagGrowFileSystem => "gptFlagGrowFileSystem",
            Field::ReadOnly => "readOnly",
            Field::FlagHidden => "flagHidden",
            Field::FlagSystem => "flagSystem",
            Field::FlagArchive => "flagArchive",
            Field::FlagAppendOnly => "flagAppendOnly",
            Field::FlagImmutable => "flagImmutable",
            Field::FlagNoAtime => "flagNoAtime",
            Field::FlagNoCow => "flagNoCow",
            Field::FlagNoDump => "flagNoDump",
            Field::FatSerial => "fatSerial",
            Field::FsUuid => "fsUUID",
            Field::FsLabel => "fsLabel",
            Field::Order => "order",
            Field::Complete => "complete",
            Field::Features => "features",
            Field::Contents => "contents",
            Field::Sha256 => "sha256",
            Field::ValidSinceUsec => "validSinceUSec",
            Field::ValidUntilUsec => "validUntilUSec",
            Field::Validity => "validity",
            Field::File => "file",
            Field::Url => "url",
            Field::Literal => "literal",
            Field::Encoding => "encoding",
            Field::EncodedSize => "encodedSize",
            Field::EncodedSha256 => "encodedSha256",
            Field::OriginalSize => "originalSize",
            Field::OriginalSha256 => "originalSha256",
            Field::Offset => "offset",
            Field::HttpHeaders => "httpHeaders",
            Field::Text => "text",
            Field::Base64 => "base64",
            Field::Mechanism => "mechanism",
            Field::Key => "key",
            Field::Data => "data",
        }
    }
}

impl fmt::Display for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A value that is not one of its type: a string that does not parse into
/// it, or bits or a file type that are none of it. It says what the value
/// was to be, and has the string, where it was one: the name that no
/// feature has, for example. It is the error of the parses of
/// [`Sha256`](crate::Sha256), [`Uuid`](crate::Uuid),
/// [`FatSerial`](crate::FatSerial), [`Features`] and
/// [`InodeType`](crate::InodeType), of [`Mode::new`](crate::Mode::new) and
/// of an inode type from a [`FileType`](std::fs::FileType).
///
/// It converts into an [`Error`] of the kind [`ErrorKind::InvalidArgument`],
/// so `?` takes it in a function that returns one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvalidValue {
    /// What the value was to be, such as "a feature of a manifest".
    expected: &'static str,
    /// The string that is not such a value, where there is one.
    text: Option<String>,
}

impl InvalidValue {
    /// A value that is none of what `expected` says, which is no string,
    /// such as bits that are no mode.
    pub(crate) const fn new(expected: &'static str) -> InvalidValue {
        InvalidValue { expected, text: None }
    }

    /// The string `text`, which is none of what `expected` says.
    pub(crate) fn with_text(expected: &'static str, text: &str) -> InvalidValue {
        InvalidValue {
            expected,
            text: Some(text.to_owned()),
        }
    }

    /// The string that is not such a value, such as the name that no
    /// feature has. None for a value that was no string.
    pub fn text(&self) -> Option<&str> {
        self.text.as_deref()
    }
}

impl fmt::Display for InvalidValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.text {
            Some(text) => write!(f, "'{}' is not {}", text.escape_debug(), self.expected),
            None => write!(f, "not {}", self.expected),
        }
    }
}

impl std::error::Error for InvalidValue {}

/// What an error was caused by.
#[derive(Debug)]
enum Cause {
    Io(io::Error),
    Json(ParseError),
}

/// What went wrong reading a manifest, or using one.
///
/// [`Error::kind`] says what kind of error it is. The other methods say
/// what it is about, as far as that is known: the record of the manifest,
/// the name of the file object, the field. The error prints as a sentence
/// for a person, which names the record it is about first, where it is
/// about one: `manifest record 5 (EFI/BOOT): ...`.
///
/// The parts live behind one allocation, like those of [`io::Error`], so
/// that a `Result` stays small.
#[derive(Debug)]
pub struct Error(Box<Inner>);

#[derive(Debug)]
struct Inner {
    kind: ErrorKind,
    message: String,
    record_number: Option<u64>,
    name: Option<String>,
    hardlink_name: Option<String>,
    raw_name: Option<OsString>,
    name_problem: Option<NameProblem>,
    field: Option<Field>,
    feature: Option<Features>,
    cause: Option<Cause>,
}

impl Error {
    pub(crate) fn new(kind: ErrorKind, message: String) -> Error {
        Error(Box::new(Inner {
            kind,
            message,
            record_number: None,
            name: None,
            hardlink_name: None,
            raw_name: None,
            name_problem: None,
            field: None,
            feature: None,
            cause: None,
        }))
    }

    /// A manifest that is malformed.
    pub(crate) fn manifest(problem: ManifestProblem, message: String) -> Error {
        Error::new(ErrorKind::Manifest(problem), message)
    }

    /// Names the record the error is about, unless one is named, or
    /// `record_number` is None: the number is not known, as for a writer
    /// behind a signed part that it did not write.
    #[must_use]
    pub(crate) fn in_record(mut self, record_number: impl Into<Option<u64>>) -> Error {
        if let Some(record_number) = record_number.into() {
            self.0.record_number.get_or_insert(record_number);
        }
        self
    }

    /// Names the file object the error is about.
    #[must_use]
    pub(crate) fn named(mut self, name: impl Into<String>) -> Error {
        self.0.name = Some(name.into());
        self
    }

    /// Names the other name of the inode the error is about.
    #[must_use]
    pub(crate) fn linked(mut self, name: NameBuf) -> Error {
        self.0.hardlink_name = Some(name.into());
        self
    }

    /// Notes the name of the file the error is about as its directory has
    /// it.
    #[must_use]
    pub(crate) fn raw_named(mut self, name: impl Into<OsString>) -> Error {
        self.0.raw_name = Some(name.into());
        self
    }

    /// Notes the rule of a name that the name of the error breaks.
    #[must_use]
    pub(crate) fn because(mut self, problem: NameProblem) -> Error {
        self.0.name_problem = Some(problem);
        self
    }

    /// Names the feature the error is about, a single one.
    #[must_use]
    pub(crate) fn about_feature(mut self, feature: Features) -> Error {
        self.0.feature = Some(feature);
        self
    }

    /// Names the field the error is about.
    #[must_use]
    pub(crate) fn at(mut self, field: Field) -> Error {
        self.0.field = Some(field);
        self
    }

    /// Notes the I/O error behind this one.
    #[must_use]
    pub(crate) fn caused_by(mut self, error: io::Error) -> Error {
        self.0.cause = Some(Cause::Io(error));
        self
    }

    /// The I/O error `error`, which `about` says what it was about, as an
    /// I/O error of its kind for code that hands I/O errors on. Where it
    /// becomes an error of this crate, it is one of the kind `kind` that
    /// says both, "about: error", and whose cause is `error`, so that the
    /// errno of the system call stays: [`ErrorKind::Io`], or
    /// [`ErrorKind::Exists`] for EEXIST where a file gets a name.
    pub(crate) fn io_about(kind: ErrorKind, about: String, error: io::Error) -> io::Error {
        let message = format!("{}: {}", about, error);
        io::Error::new(error.kind(), IoAbout(Error::new(kind, message).caused_by(error)))
    }

    /// The error `error` of the tee that takes the signed part of a
    /// manifest. A reader or a writer whose tee failed is ended: the tee
    /// missed what it was given. So a tee that would block or was
    /// interrupted is no exception, unlike an input that would block,
    /// which lost nothing. Its error becomes one of the kind Other, which
    /// keeps it as its source, so that no caller takes the error for one
    /// after which it can go on.
    pub(crate) fn callback(error: io::Error) -> Error {
        let error = match error.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => io::Error::other(error),
            _ => error,
        };
        let message = format!("handing over the signed part failed: {}", error);
        Error::new(ErrorKind::Callback, message).caused_by(error)
    }

    /// The error `error` of the verifier of a reader or of a writer, which
    /// judged a signature object, as [`Error::callback`] makes that of a
    /// tee: the reader or the writer ends with it, so one that would block
    /// or was interrupted becomes one of the kind Other, which keeps it as
    /// its source.
    pub(crate) fn verifier(error: io::Error) -> Error {
        let error = match error.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => io::Error::other(error),
            _ => error,
        };
        let message = format!("judging a signature object failed: {}", error);
        Error::new(ErrorKind::Callback, message).caused_by(error)
    }

    /// A call that writes on a writer of records that did not begin its
    /// manifest, see [`Writer::begin`](crate::Writer::begin).
    pub(crate) fn not_begun() -> Error {
        let message = "the writer did not begin its manifest, which begin or begin_signatures does first";
        Error::new(ErrorKind::InvalidArgument, message.to_string())
    }

    /// The finish of a writer that handed its signed part to a signer and
    /// that `took` no signature object: "wrote" for a writer of records, and
    /// "added" for one of a manifest.
    pub(crate) fn unsigned(took: &str) -> Error {
        let message = format!(
            "the signed part went to a signer, and the writer {} no signature object",
            took
        );
        Error::new(ErrorKind::Unsigned, message)
    }

    /// A signature object past the `max` that a reader takes, see
    /// [`Reader::set_max_signatures`](crate::Reader::set_max_signatures).
    pub(crate) fn too_many_read(max: u64) -> Error {
        let message = format!("the reader takes no more signature objects than {}", max);
        Error::new(ErrorKind::TooManySignatures, message)
    }

    /// A signature object past the `max` that a writer writes, see
    /// [`Writer::set_max_signatures`](crate::Writer::set_max_signatures).
    pub(crate) fn too_many_written(max: u64) -> Error {
        let message = format!("the writer writes no more signature objects than {}", max);
        Error::new(ErrorKind::TooManySignatures, message)
    }

    /// A record that is not JSON, that has a key twice in an object, or
    /// that has a string the specification does not permit.
    pub(crate) fn not_json(record_number: u64, error: ParseError) -> Error {
        let (problem, message) = match error.kind {
            ParseErrorKind::Syntax => (
                ManifestProblem::NotJson,
                format!("the record is not valid JSON: {}", error),
            ),
            ParseErrorKind::DuplicateKey => (
                ManifestProblem::DuplicateKey,
                format!("the record has a key twice in an object: {}", error),
            ),
            ParseErrorKind::StringRule => (
                ManifestProblem::InvalidString,
                format!("the record has an invalid string: {}", error),
            ),
        };
        let mut e = Error::manifest(problem, message).in_record(record_number);
        e.0.cause = Some(Cause::Json(error));
        e
    }

    /// The root file object, which has a name.
    pub(crate) fn root_has_name() -> Error {
        Error::manifest(ManifestProblem::RootHasName, "the root file object has a name".into()).at(Field::Name)
    }

    /// The root file object, which is not a directory.
    pub(crate) fn root_not_directory() -> Error {
        Error::manifest(
            ManifestProblem::RootNotDirectory,
            "the root file object is not a directory".into(),
        )
        .at(Field::Type)
    }

    /// A file object after the root file object that has no name, which
    /// nothing names but the record it is in, where it is in one.
    pub(crate) fn no_name() -> Error {
        Error::manifest(ManifestProblem::NoName, "the file object has no name".into()).at(Field::Name)
    }

    /// A file object in the record with the number `record_number`, where
    /// that is known, behind a signature object.
    pub(crate) fn file_after_signature(record_number: impl Into<Option<u64>>) -> Error {
        Error::manifest(
            ManifestProblem::FileAfterSignature,
            "a file object follows a signature object".into(),
        )
        .in_record(record_number)
    }

    /// Data in the record with the number `record_number`, where that is
    /// known, behind the trailer object.
    pub(crate) fn data_after_trailer(record_number: impl Into<Option<u64>>) -> Error {
        Error::manifest(
            ManifestProblem::DataAfterTrailer,
            "data follows the trailer object".into(),
        )
        .in_record(record_number)
    }

    /// A record larger than [`MAX_RECORD_SIZE`], its record separator
    /// counted. For None it is the record that is read or written, which
    /// the error names. `subject` names the object of the record otherwise,
    /// one that is in no record yet, such as one that a walk found or that
    /// a manifest writer was given, and its record would be too large.
    pub(crate) fn record_too_large(subject: Option<&dyn fmt::Display>) -> Error {
        let message = match subject {
            Some(subject) => format!("{}: its record would exceed {} bytes", subject, MAX_RECORD_SIZE),
            None => format!("the record exceeds {} bytes", MAX_RECORD_SIZE),
        };
        Error::new(ErrorKind::TooLarge, message)
    }

    /// A file object, which `subject` names, with more than
    /// [`MAX_CONTENTS`] contents objects.
    pub(crate) fn too_many_contents(subject: Subject<'_>) -> Error {
        Error::manifest(
            ManifestProblem::InvalidContents,
            subject.says(format_args!("more than {} contents entries", MAX_CONTENTS)),
        )
        .at(Field::Contents)
    }

    /// A contents object of the file object `subject` names whose offset
    /// `offset` is beyond the size `total` of its data.
    pub(crate) fn offset_beyond_data(subject: Subject<'_>, offset: u64, total: u64) -> Error {
        Error::manifest(
            ManifestProblem::InvalidContents,
            subject.says(format_args!(
                "contents offset {} is beyond the data size {}",
                offset, total
            )),
        )
        .at(Field::Offset)
    }

    /// A contents object of the file object `subject` names whose `file`
    /// is `file`, which is no name of a file for the reason `reason`.
    pub(crate) fn invalid_file_reference(subject: Subject<'_>, reason: NameProblem, file: &str) -> Error {
        Error::manifest(
            ManifestProblem::InvalidContents,
            subject.says(format_args!(
                "contents file reference: {}: '{}'",
                reason,
                file.escape_debug()
            )),
        )
        .at(Field::File)
        .because(reason)
    }

    /// `object`, which `subject` names, states the flag of the field
    /// `field`, which it cannot have, see [`FileObject::unpermitted_flag`].
    pub(crate) fn unpermitted_flag(object: &FileObject, field: Field, subject: Subject<'_>) -> Error {
        Error::manifest(
            ManifestProblem::FieldNotPermitted,
            subject.says(format_args!(
                "'{}' is not permitted on a {}",
                field,
                object.inode_type()
            )),
        )
        .at(field)
    }
}

impl Error {
    /// What kind of error this is.
    pub fn kind(&self) -> ErrorKind {
        self.0.kind
    }

    /// The number of the record the error is about, counting from 0.
    pub fn record_number(&self) -> Option<u64> {
        self.0.record_number
    }

    /// The name of the file object the error is about, as its record has
    /// it. The name can be the very thing that is wrong.
    ///
    /// For the files being added to a manifest, it is the name of the file
    /// in the manifest, and for [`ErrorKind::UnwritableName`] the name of
    /// the directory the file is in.
    pub fn name(&self) -> Option<&str> {
        self.0.name.as_deref()
    }

    /// The other name of the file, for [`ErrorKind::HardlinkMismatch`]:
    /// the name of the same inode that [`Error::name`] was compared with.
    pub fn hardlink_name(&self) -> Option<&str> {
        self.0.hardlink_name.as_deref()
    }

    /// The name of the file as its directory has it, for
    /// [`ErrorKind::UnwritableName`]: one component, which need not be
    /// UTF-8.
    pub fn raw_name(&self) -> Option<&OsStr> {
        self.0.raw_name.as_deref()
    }

    /// Which rule of a name the name breaks: for
    /// [`ErrorKind::UnwritableName`] the name [`Error::raw_name`] gives,
    /// for [`ManifestProblem::InvalidName`] the name of the record, for
    /// [`ManifestProblem::InvalidContents`] in [`Field::File`] the file a
    /// contents object refers to, for the error of a [`NameError`] the
    /// string that is no name, and for the error of an
    /// [`ExtensionNameError`] the rule a string of the form of an extension
    /// name breaks.
    pub fn name_problem(&self) -> Option<NameProblem> {
        self.0.name_problem
    }

    /// The field the error is about.
    pub fn field(&self) -> Option<Field> {
        self.0.field
    }

    /// The feature the error is about, for
    /// [`ErrorKind::FeatureUnavailable`] and for
    /// [`ErrorKind::InvalidArgument`] of options with a feature of
    /// partitions: a single one, such as [`Features::MTIME`].
    pub fn feature(&self) -> Option<Features> {
        self.0.feature
    }

    /// The I/O error behind this one, if there is one.
    pub fn io_error(&self) -> Option<&io::Error> {
        match &self.0.cause {
            Some(Cause::Io(e)) => Some(e),
            _ => None,
        }
    }

    /// What the error says, without the record it is about in front, which
    /// its Display names: for an error about the same record that says what
    /// this one said, such as the one of a call on a reader that this one
    /// ended.
    pub(crate) fn message(&self) -> impl fmt::Display + '_ {
        Message(self)
    }
}

impl fmt::Display for Error {
    /// What the error says, behind the record it is about, where it is
    /// about one: `manifest record 5`, with the name of the file object
    /// where the error has one, `manifest record 5 (EFI/BOOT)`. The record
    /// is named here alone, so every message of an error about one names it
    /// the same way, and none names it itself.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(record_number) = self.0.record_number {
            write!(f, "manifest record {}", record_number)?;
            // The root has the empty name.
            if let Some(name) = self.0.name.as_deref().filter(|name| !name.is_empty()) {
                write!(f, " ({})", name.escape_debug())?;
            }
            f.write_str(": ")?;
        }
        fmt::Display::fmt(&self.message(), f)
    }
}

/// What an error says, without the record it is about, see
/// [`Error::message`].
struct Message<'a>(&'a Error);

impl fmt::Display for Message<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Error(inner) = self.0;
        match (&inner.kind, &inner.cause) {
            // An I/O error shows as its cause, but for one that says what
            // it was about, such as one of a file of a tree or one of
            // Error::io_about().
            (ErrorKind::Io, Some(Cause::Io(e))) if inner.message.is_empty() => e.fmt(f),
            _ => f.write_str(&inner.message),
        }
    }
}

impl std::error::Error for Error {
    /// The source of the cause of the error, where it has one. The cause is
    /// an I/O error, which [`Error::io_error`] gives, or what the JSON
    /// parser said of a record. What the error says shows it already, and a
    /// reporter that prints the chain of sources would print it twice.
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.0.cause {
            Some(Cause::Io(e)) => e.source(),
            Some(Cause::Json(e)) => e.source(),
            None => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Error {
        // An error of this crate that says what an I/O error was about,
        // which the I/O error carried on its way up, see Error::io_about(),
        // is that error again.
        match error.downcast::<IoAbout>() {
            Ok(about) => about.0,
            Err(e) => Error::new(ErrorKind::Io, String::new()).caused_by(e),
        }
    }
}

impl From<InvalidValue> for Error {
    /// The value as the argument of a call that does not take it: an error
    /// of the kind [`ErrorKind::InvalidArgument`] that says what the value
    /// was to be.
    fn from(error: InvalidValue) -> Error {
        Error::new(ErrorKind::InvalidArgument, error.to_string())
    }
}

impl From<ExtensionNameError> for Error {
    /// The string as the name of an extension field that a call does not
    /// take: an error of the kind [`ErrorKind::InvalidArgument`] that says
    /// why, with the rule of a name it breaks in [`Error::name_problem`],
    /// where it breaks one.
    fn from(error: ExtensionNameError) -> Error {
        let e = Error::new(ErrorKind::InvalidArgument, error.to_string());
        match error.name_problem() {
            Some(problem) => e.because(problem),
            None => e,
        }
    }
}

impl From<ExtensionValueError> for Error {
    /// The text as the value of an extension field that a call does not
    /// take: an error of the kind [`ErrorKind::InvalidArgument`] that says
    /// the rule the text breaks and where.
    fn from(error: ExtensionValueError) -> Error {
        Error::new(ErrorKind::InvalidArgument, error.to_string())
    }
}

impl From<NameError> for Error {
    /// The string as the argument of a call that does not take it: an error
    /// of the kind [`ErrorKind::InvalidArgument`] that says why it is not
    /// the name of a file object, with the rule it breaks in
    /// [`Error::name_problem`].
    fn from(error: NameError) -> Error {
        let problem = error.name_problem();
        let message = format!(
            "'{}' is not the name of a file object: {}",
            error.as_str().escape_debug(),
            problem
        );
        Error::new(ErrorKind::InvalidArgument, message).because(problem)
    }
}

/// An error of the kind Io or Exists that says what it was about, which an
/// I/O error carries on its way up, see [`Error::io_about`].
#[derive(Debug)]
struct IoAbout(Error);

impl fmt::Display for IoAbout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl std::error::Error for IoAbout {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        std::error::Error::source(&self.0)
    }
}

impl From<Error> for io::Error {
    /// An I/O error comes back as it went in, and so does the one of a
    /// name that is taken. Any other error becomes the payload of an I/O
    /// error of the kind `InvalidData`.
    fn from(error: Error) -> io::Error {
        match *error.0 {
            Inner {
                kind: ErrorKind::Io | ErrorKind::Exists,
                cause: Some(Cause::Io(e)),
                ..
            } => e,
            inner => io::Error::new(io::ErrorKind::InvalidData, Error(Box::new(inner))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::strict::Strict;

    #[test]
    fn an_io_error_passes_through() {
        let e = Error::from(io::Error::from_raw_os_error(libc::ENOSPC));
        assert_eq!(e.kind(), ErrorKind::Io);
        assert_eq!(e.io_error().and_then(io::Error::raw_os_error), Some(libc::ENOSPC));
        assert_eq!(e.to_string(), io::Error::from_raw_os_error(libc::ENOSPC).to_string());
        assert!(std::error::Error::source(&e).is_none());
        assert_eq!(
            (e.name(), e.hardlink_name(), e.raw_name(), e.name_problem(), e.feature()),
            (None, None, None, None, None)
        );
        assert_eq!(io::Error::from(e).raw_os_error(), Some(libc::ENOSPC));
        // So does the one of a name that is taken.
        let eexist = io::Error::from_raw_os_error(libc::EEXIST);
        let e = Error::from(Error::io_about(ErrorKind::Exists, "the file 'm'".to_string(), eexist));
        assert_eq!(e.kind(), ErrorKind::Exists);
        assert_eq!(io::Error::from(e).raw_os_error(), Some(libc::EEXIST));
        // Any other error is carried by an I/O error.
        let e = Error::manifest(ManifestProblem::NoTrailer, "truncated".to_string());
        let io = io::Error::from(e);
        assert_eq!(io.kind(), io::ErrorKind::InvalidData);
        let inner = io.get_ref().and_then(|e| e.downcast_ref::<Error>()).unwrap();
        assert_eq!(inner.kind(), ErrorKind::Manifest(ManifestProblem::NoTrailer));
        assert_eq!(io.to_string(), "truncated");
    }

    /// An I/O error that says what it was about is an I/O error of its kind
    /// on the way up, and an error of the kind Io here that says both, with
    /// the I/O error as its cause. As an I/O error again it is that of the
    /// system call.
    #[test]
    fn io_errors_that_say_what_they_were_about() {
        let enoent = || io::Error::from_raw_os_error(libc::ENOENT);
        let io = Error::io_about(ErrorKind::Io, "the directory".to_string(), enoent());
        assert_eq!(io.kind(), io::ErrorKind::NotFound);
        let e = Error::from(io);
        assert_eq!(e.kind(), ErrorKind::Io);
        assert_eq!(e.io_error().and_then(io::Error::raw_os_error), Some(libc::ENOENT));
        assert_eq!(e.to_string(), format!("the directory: {}", enoent()));
        assert!(std::error::Error::source(&e).is_none());
        assert_eq!(io::Error::from(e).raw_os_error(), Some(libc::ENOENT));
    }

    /// A value that does not parse and a string that is no name are
    /// invalid arguments, which `?` takes as errors of this crate. The
    /// error of a value says what it was to be, and gives back the string
    /// where there was one. That of a name says the rule it breaks, and
    /// is about no file object.
    #[test]
    fn invalid_values_and_names() {
        fn feature(name: &str) -> Result<Features, Error> {
            Ok(name.parse()?)
        }
        fn name(text: &str) -> Result<NameBuf, Error> {
            Ok(NameBuf::new(text)?)
        }
        let refused = "hash".parse::<Features>().unwrap_err();
        assert_eq!(refused.text(), Some("hash"));
        let e = feature("hash").unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidArgument);
        assert_eq!(e.to_string(), "'hash' is not a feature of a manifest");
        assert_eq!(e.to_string(), refused.to_string());
        assert!(std::error::Error::source(&e).is_none());
        let e = Error::from(crate::Mode::new(u32::MAX).unwrap_err());
        assert_eq!(e.to_string(), "not the bits of a mode");
        let e = name("a//b").unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidArgument);
        assert_eq!(e.name_problem(), Some(NameProblem::EmptyComponent));
        assert_eq!(
            e.to_string(),
            "'a//b' is not the name of a file object: name has an empty component"
        );
        assert_eq!((e.name(), e.record_number(), e.field()), (None, None, None));
    }

    /// What an error says shows its cause, so the chain of its sources
    /// goes on after the cause, and a reporter that prints the chain prints
    /// nothing twice. io_error() gives the cause all the same.
    #[test]
    fn the_cause_shows_once() {
        #[derive(Debug)]
        struct Below;
        impl fmt::Display for Below {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("below")
            }
        }
        impl std::error::Error for Below {}
        #[derive(Debug)]
        struct Above(Below);
        impl fmt::Display for Above {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("above")
            }
        }
        impl std::error::Error for Above {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.0)
            }
        }
        let chain = |e: &Error| {
            let mut messages = vec![e.to_string()];
            let mut next = std::error::Error::source(e);
            while let Some(source) = next {
                messages.push(source.to_string());
                next = source.source();
            }
            messages
        };
        let e = Error::from(io::Error::other(Above(Below)));
        assert_eq!(chain(&e), ["above", "below"]);
        assert_eq!(e.io_error().map(|io| io.to_string()), Some("above".to_string()));
        let about = Error::from(Error::io_about(
            ErrorKind::Io,
            "a file".to_string(),
            io::Error::other(Above(Below)),
        ));
        assert_eq!(chain(&about), ["a file: above", "below"]);
        let e = Error::callback(io::Error::from(io::ErrorKind::WouldBlock));
        assert_eq!(chain(&e).len(), 1, "{:?}", chain(&e));
        assert!(e.io_error().is_some());
    }

    /// An error can be sent to another thread, shared between threads and
    /// kept for as long as needed, as an I/O error can.
    #[test]
    fn errors_are_send_and_sync() {
        fn send_sync_static<T: Send + Sync + 'static>() {}
        send_sync_static::<Error>();
    }

    #[test]
    fn what_an_error_is_about() {
        let e = Error::manifest(ManifestProblem::WrongFieldType, "message".to_string())
            .at(Field::MtimeNsec)
            .in_record(3)
            .in_record(4)
            .named("a/b");
        assert_eq!(e.kind(), ErrorKind::Manifest(ManifestProblem::WrongFieldType));
        assert_eq!(
            (e.record_number(), e.name(), e.field()),
            (Some(3), Some("a/b"), Some(Field::MtimeNsec))
        );
        assert_eq!(e.field().unwrap().to_string(), "mTimeNSec");
        assert_eq!(e.to_string(), "manifest record 3 (a/b): message");
        assert!(e.io_error().is_none() && std::error::Error::source(&e).is_none());
        // What only some errors are about.
        assert_eq!(
            (e.hardlink_name(), e.raw_name(), e.name_problem(), e.feature()),
            (None, None, None, None)
        );
        let e = Error::manifest(ManifestProblem::InvalidName, String::new()).because(NameProblem::TooLong);
        assert_eq!(e.name_problem(), Some(NameProblem::TooLong));
        let text = "{";
        let json = serde_json::from_str::<serde_json::Value>(text).unwrap_err();
        let e = Error::not_json(7, Strict::default().error(text, &json));
        assert_eq!(e.kind(), ErrorKind::Manifest(ManifestProblem::NotJson));
        assert_eq!(e.record_number(), Some(7));
        assert_eq!(
            e.to_string(),
            "manifest record 7: the record is not valid JSON: EOF while parsing an object at byte 1"
        );
        assert!(std::error::Error::source(&e).is_none());
    }

    /// An error about a record names it in front of what it says, with the
    /// name of the file object where it has one, and the root as the
    /// record alone. One about no record says what it says.
    #[test]
    fn errors_name_their_records() {
        let message_for = |record_number: Option<u64>, name: Option<&str>| {
            let e = Error::manifest(ManifestProblem::Contradiction, "it is wrong".to_string());
            let e = e.in_record(record_number);
            match name {
                Some(name) => e.named(name),
                None => e,
            }
            .to_string()
        };
        assert_eq!(
            message_for(Some(5), Some("a/b")),
            "manifest record 5 (a/b): it is wrong"
        );
        assert_eq!(
            message_for(Some(5), Some("a\nb")),
            "manifest record 5 (a\\nb): it is wrong"
        );
        assert_eq!(message_for(Some(5), None), "manifest record 5: it is wrong");
        assert_eq!(message_for(Some(0), Some("")), "manifest record 0: it is wrong");
        assert_eq!(message_for(None, Some("a/b")), "it is wrong");
        assert_eq!(message_for(None, None), "it is wrong");
        // An I/O error says what its cause says, behind the record.
        let io = Error::from(io::Error::from_raw_os_error(libc::EIO)).in_record(2);
        let cause = io::Error::from_raw_os_error(libc::EIO);
        assert_eq!(io.to_string(), format!("manifest record 2: {}", cause));
    }

    /// The names of the problems the vectors of tests/refused.jsonl do not
    /// hold: those of the bytes of a manifest that are not UTF-8, that do not
    /// start with a record separator or that are too large.
    #[test]
    fn problem_names() {
        for (problem, name) in [
            (ManifestProblem::NotUtf8, "notUtf8"),
            (ManifestProblem::NoRecordSeparator, "recordSeparator"),
            (ManifestProblem::RecordTooLarge, "recordTooLarge"),
        ] {
            assert_eq!(problem.as_str(), name);
        }
    }

    /// Where `problem` is in [`ManifestProblem::ALL`]. As a constant it does
    /// not build for a problem that ALL lacks.
    const fn position_in_all(problem: ManifestProblem) -> usize {
        let mut position = 0;
        while position < ManifestProblem::ALL.len() {
            if ManifestProblem::ALL[position] as usize == problem as usize {
                return position;
            }
            position += 1;
        }
        panic!("ManifestProblem::ALL lacks a problem");
    }

    /// ALL holds every problem once, in the order of the variants, and no
    /// two problems have the same name. The match names every problem, so
    /// a problem added to the enum does not build without an arm here, and
    /// its arm, a constant, does not build until ALL has the problem.
    #[test]
    fn all_problems() {
        let position = |problem: ManifestProblem| match problem {
            ManifestProblem::NotJson => const { position_in_all(ManifestProblem::NotJson) },
            ManifestProblem::DuplicateKey => const { position_in_all(ManifestProblem::DuplicateKey) },
            ManifestProblem::InvalidString => const { position_in_all(ManifestProblem::InvalidString) },
            ManifestProblem::NotObject => const { position_in_all(ManifestProblem::NotObject) },
            ManifestProblem::NotUtf8 => const { position_in_all(ManifestProblem::NotUtf8) },
            ManifestProblem::NulByte => const { position_in_all(ManifestProblem::NulByte) },
            ManifestProblem::NoRecordSeparator => const { position_in_all(ManifestProblem::NoRecordSeparator) },
            ManifestProblem::RecordTooLarge => const { position_in_all(ManifestProblem::RecordTooLarge) },
            ManifestProblem::NoObjects => const { position_in_all(ManifestProblem::NoObjects) },
            ManifestProblem::NoTrailer => const { position_in_all(ManifestProblem::NoTrailer) },
            ManifestProblem::DataAfterTrailer => const { position_in_all(ManifestProblem::DataAfterTrailer) },
            ManifestProblem::FileAfterSignature => const { position_in_all(ManifestProblem::FileAfterSignature) },
            ManifestProblem::InvalidMediaType => const { position_in_all(ManifestProblem::InvalidMediaType) },
            ManifestProblem::RootHasName => const { position_in_all(ManifestProblem::RootHasName) },
            ManifestProblem::RootNotDirectory => const { position_in_all(ManifestProblem::RootNotDirectory) },
            ManifestProblem::NoName => const { position_in_all(ManifestProblem::NoName) },
            ManifestProblem::InvalidName => const { position_in_all(ManifestProblem::InvalidName) },
            ManifestProblem::DuplicateName => const { position_in_all(ManifestProblem::DuplicateName) },
            ManifestProblem::Misplaced => const { position_in_all(ManifestProblem::Misplaced) },
            ManifestProblem::OutOfOrder => const { position_in_all(ManifestProblem::OutOfOrder) },
            ManifestProblem::UnlistedFeature => const { position_in_all(ManifestProblem::UnlistedFeature) },
            ManifestProblem::NoTarget => const { position_in_all(ManifestProblem::NoTarget) },
            ManifestProblem::UnknownType => const { position_in_all(ManifestProblem::UnknownType) },
            ManifestProblem::WrongFieldType => const { position_in_all(ManifestProblem::WrongFieldType) },
            ManifestProblem::FieldOutOfRange => const { position_in_all(ManifestProblem::FieldOutOfRange) },
            ManifestProblem::FieldNotPermitted => const { position_in_all(ManifestProblem::FieldNotPermitted) },
            ManifestProblem::Contradiction => const { position_in_all(ManifestProblem::Contradiction) },
            ManifestProblem::InvalidContents => const { position_in_all(ManifestProblem::InvalidContents) },
            ManifestProblem::InvalidSignature => const { position_in_all(ManifestProblem::InvalidSignature) },
            ManifestProblem::InvalidExtendedAttributes => {
                const { position_in_all(ManifestProblem::InvalidExtendedAttributes) }
            }
            ManifestProblem::FieldCase => const { position_in_all(ManifestProblem::FieldCase) },
            ManifestProblem::KeyNotPrintable => const { position_in_all(ManifestProblem::KeyNotPrintable) },
            ManifestProblem::EmptyRecord => const { position_in_all(ManifestProblem::EmptyRecord) },
            ManifestProblem::DirectoryNotPermitted => const { position_in_all(ManifestProblem::DirectoryNotPermitted) },
        };
        for (i, &problem) in ManifestProblem::ALL.iter().enumerate() {
            assert_eq!((position(problem), problem as usize), (i, i), "{:?}", problem);
        }
        let names: std::collections::HashSet<&str> =
            ManifestProblem::ALL.iter().map(|problem| problem.as_str()).collect();
        assert_eq!(names.len(), ManifestProblem::ALL.len());
    }

    /// The names of the kinds are stable, and those of a malformed manifest
    /// are the names of its problems. No two kinds have the same name.
    #[test]
    fn kind_names() {
        let kinds = [
            (ErrorKind::Io, "io"),
            (ErrorKind::Exists, "exists"),
            (ErrorKind::Duplicate, "duplicate"),
            (ErrorKind::Changed, "changed"),
            (ErrorKind::HardlinkMismatch, "hardlinkMismatch"),
            (ErrorKind::UnwritableName, "unwritableName"),
            (ErrorKind::NotDirectory, "notDirectory"),
            (ErrorKind::FeatureUnavailable, "featureUnavailable"),
            (ErrorKind::InvalidArgument, "invalidArgument"),
            (ErrorKind::Loop, "loop"),
            (ErrorKind::MissingParent, "missingParent"),
            (ErrorKind::TooLarge, "tooLarge"),
            (ErrorKind::Ended, "ended"),
            (ErrorKind::Revoked, "revoked"),
            (ErrorKind::NotYetValid, "notYetValid"),
            (ErrorKind::Expired, "expired"),
            (ErrorKind::Callback, "callback"),
            (ErrorKind::Unsigned, "unsigned"),
            (ErrorKind::NotVerified, "notVerified"),
            (ErrorKind::TooManySignatures, "tooManySignatures"),
        ];
        let mut names = std::collections::HashSet::new();
        for (kind, name) in kinds {
            assert_eq!((kind.as_str(), kind.to_string().as_str()), (name, name));
            assert!(names.insert(name), "{}", name);
        }
        for &problem in ManifestProblem::ALL {
            assert_eq!(problem.to_string(), problem.as_str());
            let kind = ErrorKind::Manifest(problem);
            assert_eq!(
                (kind.as_str(), kind.to_string().as_str()),
                (problem.as_str(), problem.as_str())
            );
            assert!(!names.contains(kind.as_str()), "{}", kind);
        }
    }
}
