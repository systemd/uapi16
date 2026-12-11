// SPDX-License-Identifier: LGPL-2.1-or-later
//! The objects of a manifest.

use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::fs;
use std::num::NonZeroU64;
use std::ops::{BitAnd, BitOr, Deref, Not};
use std::os::unix::fs::FileTypeExt;
use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::error::{Error, ErrorKind, Field, InvalidValue};
use crate::extension::{ExtensionName, ExtensionValue, Extensions};
use crate::hex::Hex;
use crate::record_decoder::{ContentsChecked, SizeAndHash, Vacant};
use crate::wipe::WipedString;
use crate::{Complete, Features, FilePath, FilePathBuf, Name, NameBuf, Order, Sha256, STRING_RULES};

/// The inode type of a file object, its `type` field.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum InodeType {
    /// `reg`: a regular file.
    Regular,
    /// `dir`: a directory.
    Directory,
    /// `lnk`: a symbolic link.
    Symlink,
    /// `fifo`: a FIFO.
    Fifo,
    /// `chr`: a character device node.
    CharDevice,
    /// `blk`: a block device node.
    BlockDevice,
    /// `sock`: a socket.
    Socket,
}

impl InodeType {
    /// What a value that is no inode type was to be.
    const EXPECTED: &'static str = "an inode type";

    /// The name the type has in a manifest.
    pub const fn as_str(self) -> &'static str {
        match self {
            InodeType::Regular => "reg",
            InodeType::Directory => "dir",
            InodeType::Symlink => "lnk",
            InodeType::Fifo => "fifo",
            InodeType::CharDevice => "chr",
            InodeType::BlockDevice => "blk",
            InodeType::Socket => "sock",
        }
    }

    /// Whether an object of this type has data: a regular file the bytes
    /// it holds, a symbolic link its target and a directory a manifest of
    /// its own. Only such an object has a size, contents objects and a
    /// hash.
    pub const fn has_data(self) -> bool {
        matches!(self, InodeType::Regular | InodeType::Symlink | InodeType::Directory)
    }

    /// Whether this is a device node, which has a major and a minor
    /// number.
    pub const fn is_device(self) -> bool {
        matches!(self, InodeType::CharDevice | InodeType::BlockDevice)
    }

    /// The type that the bits of the file type in `st_mode` say, as stat()
    /// gives it, and as the C API takes it. The other bits are not read,
    /// and bits of the file type that are no type fail.
    ///
    /// ```
    /// use uapi16::InodeType;
    ///
    /// assert_eq!(InodeType::from_st_mode(0o100644), Ok(InodeType::Regular));
    /// assert_eq!(InodeType::from_st_mode(0o040000), Ok(InodeType::Directory));
    /// assert!(InodeType::from_st_mode(0o644).is_err());
    /// ```
    pub fn from_st_mode(st_mode: u32) -> Result<InodeType, InvalidValue> {
        Ok(match st_mode & libc::S_IFMT {
            libc::S_IFREG => InodeType::Regular,
            libc::S_IFDIR => InodeType::Directory,
            libc::S_IFLNK => InodeType::Symlink,
            libc::S_IFIFO => InodeType::Fifo,
            libc::S_IFCHR => InodeType::CharDevice,
            libc::S_IFBLK => InodeType::BlockDevice,
            libc::S_IFSOCK => InodeType::Socket,
            _ => return Err(InvalidValue::new("the bits of a file type")),
        })
    }
}

impl fmt::Display for InodeType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for InodeType {
    type Err = InvalidValue;

    fn from_str(name: &str) -> Result<InodeType, InvalidValue> {
        Ok(match name {
            "reg" => InodeType::Regular,
            "dir" => InodeType::Directory,
            "lnk" => InodeType::Symlink,
            "fifo" => InodeType::Fifo,
            "chr" => InodeType::CharDevice,
            "blk" => InodeType::BlockDevice,
            "sock" => InodeType::Socket,
            _ => return Err(InvalidValue::with_text(InodeType::EXPECTED, name)),
        })
    }
}

/// The inode type of a file, from the file type its metadata gives.
///
/// ```
/// use uapi16::InodeType;
///
/// let metadata = std::fs::symlink_metadata("/")?;
/// assert_eq!(InodeType::try_from(metadata.file_type()), Ok(InodeType::Directory));
/// # Ok::<(), std::io::Error>(())
/// ```
impl TryFrom<fs::FileType> for InodeType {
    type Error = InvalidValue;

    fn try_from(file_type: fs::FileType) -> Result<InodeType, InvalidValue> {
        Ok(if file_type.is_file() {
            InodeType::Regular
        } else if file_type.is_dir() {
            InodeType::Directory
        } else if file_type.is_symlink() {
            InodeType::Symlink
        } else if file_type.is_fifo() {
            InodeType::Fifo
        } else if file_type.is_char_device() {
            InodeType::CharDevice
        } else if file_type.is_block_device() {
            InodeType::BlockDevice
        } else if file_type.is_socket() {
            InodeType::Socket
        } else {
            return Err(InvalidValue::new(InodeType::EXPECTED));
        })
    }
}

/// The access mode of a file object, its `mode` field: the permission
/// bits with the set-user-ID, the set-group-ID and the sticky bit.
///
/// ```
/// use uapi16::Mode;
///
/// let mode = Mode::new(0o644)?;
/// assert!(mode.is_writable());
/// assert!(!Mode::new(0o444)?.is_writable());
/// assert!(Mode::new(0o100644).is_err());
/// assert_eq!(Mode::from_st_mode(0o100644)?, mode);
/// # Ok::<(), uapi16::InvalidValue>(())
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Mode(u32);

impl Mode {
    /// Every bit a mode can have. The specification gives `mode` the range
    /// `0o0000` to `0o7777`: the permission bits, the set-user-ID, the
    /// set-group-ID and the sticky bit.
    const ALL: u32 = 0o7777;
    /// The three 'w' bits of the specification: the write permission of
    /// the owner, of the group and of everybody else.
    const WRITE: u32 = 0o222;

    /// The mode with the bits of `bits` that a mode has, and without any
    /// other, such as those of the file type in an `st_mode` that the
    /// kernel gave.
    pub(crate) const fn from_bits_truncate(bits: u32) -> Mode {
        Mode(bits & Mode::ALL)
    }

    /// The mode of `st_mode`, as stat() gives it, and as the C API takes
    /// it: its permission bits with the set-user-ID, the set-group-ID and
    /// the sticky bit. The bits of the file type are not read, see
    /// [`InodeType::from_st_mode`], and any other bit fails.
    pub fn from_st_mode(st_mode: u32) -> Result<Mode, InvalidValue> {
        Mode::new(st_mode & !libc::S_IFMT)
    }

    /// The mode with the bits `bits`. Bits that a mode does not have, such
    /// as those of the file type in an `st_mode`, fail.
    pub fn new(bits: u32) -> Result<Mode, InvalidValue> {
        if bits & !Mode::ALL == 0 {
            Ok(Mode(bits))
        } else {
            Err(InvalidValue::new("the bits of a mode"))
        }
    }

    /// The bits of the mode.
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Whether anybody has write permission.
    pub const fn is_writable(self) -> bool {
        self.0 & Mode::WRITE != 0
    }
}

impl From<Mode> for u32 {
    fn from(mode: Mode) -> u32 {
        mode.0
    }
}

impl fmt::Debug for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Mode({:#o})", self.0)
    }
}

/// The `validity` field of a file object.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Validity {
    /// `good`, and any value the specification adds later.
    #[default]
    Good,
    /// `revoked`: the file is not to be used anymore.
    Revoked,
}

impl Validity {
    /// The value of `validity` that says this.
    pub const fn as_str(self) -> &'static str {
        match self {
            Validity::Good => "good",
            Validity::Revoked => "revoked",
        }
    }
}

impl fmt::Display for Validity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// When a file may be used: from `validSinceUSec` on and before
/// `validUntilUSec`, unless `validity` says it is revoked.
///
/// A file object and the root file object both have these fields. The
/// window of a directory is that of everything in it, as the specification
/// has it: "If a directory file object is invalidated via these two
/// settings, then all file objects within it are invalidated implicitly
/// too." The same goes for `validity`: "If a directory file object is
/// revoked, then all file objects within it are revoked implicitly too.
/// This specifically means that a revoked root directory object revokes
/// the whole manifest file." So the window of the root file object is
/// that of the whole manifest.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ValidityWindow {
    pub(crate) valid_since_usec: u64,
    pub(crate) valid_until_usec: Option<u64>,
    pub(crate) validity: Validity,
}

impl ValidityWindow {
    /// `validSinceUSec`: the file is not to be used before this time, in
    /// microseconds since the epoch.
    pub fn valid_since_usec(&self) -> u64 {
        self.valid_since_usec
    }

    /// Sets `validSinceUSec`.
    pub fn set_valid_since_usec(&mut self, valid_since_usec: u64) {
        self.valid_since_usec = valid_since_usec;
    }

    /// `validUntilUSec`: the file is not to be used from this time on, in
    /// microseconds since the epoch. A manifest has any but `u64::MAX`.
    pub fn valid_until_usec(&self) -> Option<u64> {
        self.valid_until_usec
    }

    /// Sets `validUntilUSec`.
    pub fn set_valid_until_usec(&mut self, valid_until_usec: Option<u64>) {
        self.valid_until_usec = valid_until_usec;
    }

    /// `validity`: whether the file is revoked.
    pub fn validity(&self) -> Validity {
        self.validity
    }

    /// Sets `validity`.
    pub fn set_validity(&mut self, validity: Validity) {
        self.validity = validity;
    }

    /// What keeps what the window is of from being used at the time
    /// `now_usec`, in microseconds since the epoch, as the kind of its
    /// error, with what a message says of it: that it is revoked, or that
    /// the time is outside the window. None where nothing does.
    fn problem(&self, now_usec: u64) -> Option<(ErrorKind, &'static str)> {
        if self.validity == Validity::Revoked {
            Some((ErrorKind::Revoked, "is revoked"))
        } else if now_usec < self.valid_since_usec {
            Some((ErrorKind::NotYetValid, "is not valid yet"))
        } else if self.valid_until_usec.is_some_and(|until| now_usec >= until) {
            Some((ErrorKind::Expired, "has expired"))
        } else {
            None
        }
    }

    /// Checks that what the window is of, which a message calls `subject`,
    /// may be used at the time `now_usec`, in microseconds since the epoch:
    /// that it is not revoked and that the time is inside the window.
    fn check(&self, now_usec: u64, subject: impl fmt::Display) -> Result<(), Error> {
        match self.problem(now_usec) {
            Some((kind, problem)) => Err(Error::new(kind, format!("{} {}", subject, problem))),
            None => Ok(()),
        }
    }

    /// Whether the window lets what it is of be used at any time: it has
    /// no start and no end, and it is not revoked.
    pub(crate) fn is_open(&self) -> bool {
        self.valid_since_usec == 0 && self.valid_until_usec.is_none() && self.validity != Validity::Revoked
    }
}

/// The window a file object inherits from the directories it is in and
/// from the root file object, see [`ValidityWindow`]: the part of their
/// windows that all of them share, whether one of them is revoked, and
/// which of them its start, its end and the revocation are of. A reader
/// notes it in each file object it hands out, and
/// [`FileObject::check_validity`] holds the object against it. It is none
/// of the fields of the object: a writer writes nothing of it, `==` leaves
/// it out, and the setters of the object leave it alone, but for
/// [`FileObject::set_name`] where the object leaves its directory.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct InheritedWindow {
    valid_since_usec: u64,
    valid_until_usec: Option<u64>,
    /// Which window the start is of: that of the directory whose name is
    /// as many bytes of the name of the object long, or of the root for 0.
    valid_since_of: u16,
    /// The same for the end.
    valid_until_of: u16,
    /// The same for the revocation, where one of the windows is revoked.
    revoked_by: Option<u16>,
}

// A name is no longer than the lengths of InheritedWindow can count.
const _: () = assert!(Name::MAX_LEN <= u16::MAX as usize);

impl InheritedWindow {
    /// The window of the root file object, whose window is `window`.
    pub(crate) fn from_root(window: ValidityWindow) -> InheritedWindow {
        InheritedWindow {
            valid_since_usec: window.valid_since_usec,
            valid_until_usec: window.valid_until_usec,
            valid_since_of: 0,
            valid_until_of: 0,
            revoked_by: (window.validity == Validity::Revoked).then_some(0),
        }
    }

    /// The part of the window that the window `window` of the directory
    /// whose name is `len` bytes long shares: the later start and the
    /// earlier end, each with the window it is of, and a revocation of
    /// either. Where the two are the same, or both are revoked, the one of
    /// this window is kept, which is that of a directory further up or of
    /// the root.
    pub(crate) fn within(self, len: u16, window: ValidityWindow) -> InheritedWindow {
        let mut shared = self;
        if window.valid_since_usec > self.valid_since_usec {
            (shared.valid_since_usec, shared.valid_since_of) = (window.valid_since_usec, len);
        }
        if let Some(until) = window
            .valid_until_usec
            .filter(|&until| self.valid_until_usec.is_none_or(|end| until < end))
        {
            (shared.valid_until_usec, shared.valid_until_of) = (Some(until), len);
        }
        if window.validity == Validity::Revoked && self.revoked_by.is_none() {
            shared.revoked_by = Some(len);
        }
        shared
    }

    /// Whether a directory the object is in, or the root, is revoked.
    fn is_revoked(self) -> bool {
        self.revoked_by.is_some()
    }

    /// Checks that nothing the file object with the name `name` is in is
    /// revoked, and that the time `now_usec` is inside the window it
    /// inherited. The error names the directory that is revoked or whose
    /// window the time is not in, or says the manifest for the root.
    fn check(self, now_usec: u64, name: &str) -> Result<(), Error> {
        let window = ValidityWindow {
            valid_since_usec: self.valid_since_usec,
            valid_until_usec: self.valid_until_usec,
            validity: match self.revoked_by {
                Some(_) => Validity::Revoked,
                None => Validity::Good,
            },
        };
        let Some((kind, problem)) = window.problem(now_usec) else {
            return Ok(());
        };
        let directory_len = match kind {
            ErrorKind::Revoked => self.revoked_by.unwrap_or(0),
            ErrorKind::NotYetValid => self.valid_since_of,
            _ => self.valid_until_of,
        };
        let message = match name.get(..usize::from(directory_len)).filter(|_| directory_len > 0) {
            Some(directory) => format!(
                "'{}' is in '{}', which {}",
                name.escape_debug(),
                directory.escape_debug(),
                problem
            ),
            None => format!("'{}' is in the manifest, which {}", name.escape_debug(), problem),
        };
        Err(Error::new(kind, message))
    }
}

/// A UUID, as the `fsUUID`, `gptUuid`, `gptTypeUuid` and `gptDiskUuid`
/// fields carry one.
///
/// It prints the way RFC 9562 writes it, in lower case. It parses from
/// that form in either case, from 32 hex digits without the hyphens, and
/// from both with `urn:uuid:` in front.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Uuid([u8; Uuid::SIZE]);

impl Uuid {
    /// The size of a UUID in bytes.
    pub const SIZE: usize = 16;
    /// The bytes of the fields the text form writes as groups, which the
    /// hyphens separate. They are named after the fields of the time-based
    /// UUID, version 1 in RFC 9562, whose layout the text form follows.
    const TIME_LOW: usize = 4;
    const TIME_MID: usize = 2;
    const TIME_HIGH_AND_VERSION: usize = 2;
    const CLOCK_SEQ_AND_VARIANT: usize = 2;
    const NODE: usize = 6;
    const GROUPS: [usize; 5] = [
        Uuid::TIME_LOW,
        Uuid::TIME_MID,
        Uuid::TIME_HIGH_AND_VERSION,
        Uuid::CLOCK_SEQ_AND_VARIANT,
        Uuid::NODE,
    ];
    /// What separates the groups.
    const HYPHEN: u8 = b'-';
    /// What a UUID can have in front, in either case.
    const URN: &'static str = "urn:uuid:";
    /// The hex digits of one byte.
    const DIGITS_PER_BYTE: usize = 2;

    /// The UUID with the bytes `bytes`.
    pub const fn new(bytes: [u8; Uuid::SIZE]) -> Uuid {
        Uuid(bytes)
    }

    /// The bytes of the UUID.
    pub fn as_bytes(&self) -> &[u8; Uuid::SIZE] {
        &self.0
    }
}

impl fmt::Display for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut rest = &self.0[..];
        for (i, &group) in Uuid::GROUPS.iter().enumerate() {
            if i > 0 {
                fmt::Write::write_char(f, char::from(Uuid::HYPHEN))?;
            }
            let (bytes, tail) = rest.split_at(group);
            Hex(bytes).fmt(f)?;
            rest = tail;
        }
        Ok(())
    }
}

impl fmt::Debug for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Uuid({})", self)
    }
}

impl FromStr for Uuid {
    type Err = InvalidValue;

    fn from_str(text: &str) -> Result<Uuid, InvalidValue> {
        let invalid = || InvalidValue::with_text("a UUID", text);
        // Compare bytes: the string comes from a manifest, and cutting it
        // at a byte offset could cut a character.
        let text = match text.as_bytes().split_at_checked(Uuid::URN.len()) {
            Some((urn, rest)) if urn.eq_ignore_ascii_case(Uuid::URN.as_bytes()) => rest,
            _ => text.as_bytes(),
        };
        let mut digits = [0u8; Uuid::SIZE * Uuid::DIGITS_PER_BYTE];
        let hyphens = Uuid::GROUPS.len() - 1;
        let hyphenated = text.len() == digits.len() + hyphens;
        if !hyphenated && text.len() != digits.len() {
            return Err(invalid());
        }
        // The digits without the hyphens between the groups. Anything else
        // that is not a hex digit fails to decode.
        let mut out = &mut digits[..];
        let mut rest = text;
        for (i, &group) in Uuid::GROUPS.iter().enumerate() {
            if hyphenated && i > 0 {
                rest = rest.strip_prefix(&[Uuid::HYPHEN]).ok_or_else(invalid)?;
            }
            let (hex, tail) = rest
                .split_at_checked(group * Uuid::DIGITS_PER_BYTE)
                .ok_or_else(invalid)?;
            let (group_digits, left) = out.split_at_mut(hex.len());
            group_digits.copy_from_slice(hex);
            out = left;
            rest = tail;
        }
        std::str::from_utf8(&digits)
            .ok()
            .and_then(Hex::decode_array)
            .map(Uuid)
            .ok_or_else(invalid)
    }
}

/// The `gpt` fields of a file object that describe a regular file as a
/// partition of a GPT partition table: those of its entry in the table.
///
/// `gptFlags` holds all attribute flags of the entry. `gptFlagNoAuto`,
/// `gptFlagGrowFileSystem` and `readOnly` give one of them each, and where
/// a flag is given both ways the two agree. Where the manifest lists the
/// feature of one of these three fields, a regular file without the field
/// has its flag cleared. Where it lists `gpt-flags`, a regular file
/// without `gptFlags` has only those flags set whose fields are true. A
/// reader fills them in so: `gptFlagNoAuto` and `gptFlagGrowFileSystem` as
/// false and `gptFlags` as those flags, noted as filled in, see
/// [`FilledIn`]. So in a manifest that lists `gpt-flags`,
/// `gpt-flag-no-auto` or `gpt-flag-grow-file-system` every regular file
/// has a `GptPartition`. A `gptFlags` that a reader filled in stays as it
/// is when one of the three fields is set later.
/// [`FileObject::retain_features`] takes it from the three fields as they
/// are before it takes any of them away, so that the partition keeps its
/// flags.
///
/// A reader checks the fields against each other, and a writer checks them
/// the same way. What a reader filled in counts as not there in both
/// checks, and a `gptFlags` that is not there agrees with any of the three
/// fields. The writer leaves out what a reader filled in, a flag that is
/// false and a `gptFlags` with only those flags set whose fields are true,
/// which mean the same there.
///
/// `==` compares which values a reader filled in as well, as it does for a
/// [`FileObject`]. [`GptPartition::eq_ignore_filled_in`] compares the
/// values alone.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct GptPartition {
    pub(crate) label: Option<String>,
    pub(crate) uuid: Option<Uuid>,
    pub(crate) type_uuid: Option<Uuid>,
    pub(crate) flags: Option<u64>,
    pub(crate) flag_no_auto: Option<bool>,
    pub(crate) flag_grow_file_system: Option<bool>,
    /// Which flags a reader filled in.
    pub(crate) filled_in: FilledIn,
}

impl GptPartition {
    /// The bits the flags of the Discoverable Partitions Specification
    /// have in the attribute flags.
    const FLAG_NO_AUTO_BIT: u32 = 63;
    const FLAG_READ_ONLY_BIT: u32 = 60;
    const FLAG_GROW_FILE_SYSTEM_BIT: u32 = 59;
    /// The flag `gptFlagNoAuto` mirrors in `gptFlags`.
    pub const FLAG_NO_AUTO: u64 = 1 << GptPartition::FLAG_NO_AUTO_BIT;
    /// The flag `readOnly` mirrors in `gptFlags`. It has no `gptFlag`
    /// field of its own.
    pub const FLAG_READ_ONLY: u64 = 1 << GptPartition::FLAG_READ_ONLY_BIT;
    /// The flag `gptFlagGrowFileSystem` mirrors in `gptFlags`.
    pub const FLAG_GROW_FILE_SYSTEM: u64 = 1 << GptPartition::FLAG_GROW_FILE_SYSTEM_BIT;
    /// The longest partition label, in UTF-16 units.
    pub const MAX_LABEL_LEN: usize = 36;

    /// `gptLabel`: the partition label, at most 36 UTF-16 units.
    pub fn label(&self) -> Option<&str> {
        self.label.as_deref()
    }

    /// Sets `gptLabel`.
    pub fn set_label(&mut self, label: Option<String>) {
        self.label = label;
    }

    /// `gptUuid`: the partition UUID.
    pub fn uuid(&self) -> Option<Uuid> {
        self.uuid
    }

    /// Sets `gptUuid`.
    pub fn set_uuid(&mut self, uuid: Option<Uuid>) {
        self.uuid = uuid;
    }

    /// `gptTypeUuid`: the partition type UUID.
    pub fn type_uuid(&self) -> Option<Uuid> {
        self.type_uuid
    }

    /// Sets `gptTypeUuid`.
    pub fn set_type_uuid(&mut self, type_uuid: Option<Uuid>) {
        self.type_uuid = type_uuid;
    }

    /// `gptFlags`: the attribute flags of the partition entry.
    pub fn flags(&self) -> Option<u64> {
        self.flags
    }

    /// Sets `gptFlags`.
    pub fn set_flags(&mut self, flags: Option<u64>) {
        self.flags = flags;
        self.filled_in.remove(Field::GptFlags);
    }

    /// `gptFlagNoAuto`: the flag of that name in the Discoverable
    /// Partitions Specification, [`GptPartition::FLAG_NO_AUTO`].
    pub fn flag_no_auto(&self) -> Option<bool> {
        self.flag_no_auto
    }

    /// Sets `gptFlagNoAuto`.
    pub fn set_flag_no_auto(&mut self, flag_no_auto: Option<bool>) {
        self.flag_no_auto = flag_no_auto;
        self.filled_in.remove(Field::GptFlagNoAuto);
    }

    /// `gptFlagGrowFileSystem`: the flag of that name in the Discoverable
    /// Partitions Specification, [`GptPartition::FLAG_GROW_FILE_SYSTEM`].
    pub fn flag_grow_file_system(&self) -> Option<bool> {
        self.flag_grow_file_system
    }

    /// Sets `gptFlagGrowFileSystem`.
    pub fn set_flag_grow_file_system(&mut self, flag_grow_file_system: Option<bool>) {
        self.flag_grow_file_system = flag_grow_file_system;
        self.filled_in.remove(Field::GptFlagGrowFileSystem);
    }

    /// Fills in what `features`, which the manifest records, say about the
    /// flags a regular file does not have: `gptFlags` is `flags`, the flags
    /// that the other fields of the file give, see
    /// [`FileObject::default_gpt_flags`], and `gptFlagNoAuto` and
    /// `gptFlagGrowFileSystem` are false. Each is noted as filled in.
    pub(crate) fn fill_in(&mut self, features: Features, flags: u64) {
        if features.contains(Features::GPT_FLAGS) && self.flags.is_none() {
            self.flags = Some(flags);
            self.filled_in.insert(Field::GptFlags);
        }
        if features.contains(Features::GPT_FLAG_NO_AUTO) && self.flag_no_auto.is_none() {
            self.flag_no_auto = Some(false);
            self.filled_in.insert(Field::GptFlagNoAuto);
        }
        if features.contains(Features::GPT_FLAG_GROW_FILE_SYSTEM) && self.flag_grow_file_system.is_none() {
            self.flag_grow_file_system = Some(false);
            self.filled_in.insert(Field::GptFlagGrowFileSystem);
        }
    }

    /// `gptFlags`, as the record of the object has it: None where a reader
    /// filled it in.
    pub(crate) fn stated_flags(&self) -> Option<u64> {
        self.flags.filter(|_| !self.filled_in.contains(Field::GptFlags))
    }

    /// `gptFlagNoAuto`, as the record of the object has it.
    pub(crate) fn stated_flag_no_auto(&self) -> Option<bool> {
        self.flag_no_auto
            .filter(|_| !self.filled_in.contains(Field::GptFlagNoAuto))
    }

    /// `gptFlagGrowFileSystem`, as the record of the object has it.
    pub(crate) fn stated_flag_grow_file_system(&self) -> Option<bool> {
        self.flag_grow_file_system
            .filter(|_| !self.filled_in.contains(Field::GptFlagGrowFileSystem))
    }

    /// Whether `other` has the same values, whichever a reader filled in.
    /// `==` compares which values a reader filled in as well.
    pub fn eq_ignore_filled_in(&self, other: &GptPartition) -> bool {
        GptPartition {
            filled_in: other.filled_in,
            ..self.clone()
        } == *other
    }

    /// Whether none of the fields is set, so that the object they are of
    /// describes no partition. Only a regular file describes one.
    pub fn is_empty(&self) -> bool {
        self.label.is_none()
            && self.uuid.is_none()
            && self.type_uuid.is_none()
            && self.flags.is_none()
            && self.flag_no_auto.is_none()
            && self.flag_grow_file_system.is_none()
    }

    /// Whether the partition has `field`, one of the fields of a partition
    /// among [`FileObject::FEATURE_FIELDS`], other than one a reader
    /// filled in.
    pub(crate) fn has_feature_field(&self, field: Field) -> bool {
        if self.filled_in.contains(field) {
            return false;
        }
        match field {
            Field::GptFlagGrowFileSystem => self.flag_grow_file_system.is_some(),
            Field::GptFlagNoAuto => self.flag_no_auto.is_some(),
            Field::GptFlags => self.flags.is_some(),
            Field::GptLabel => self.label.is_some(),
            Field::GptTypeUuid => self.type_uuid.is_some(),
            Field::GptUuid => self.uuid.is_some(),
            _ => false,
        }
    }

    /// The features whose fields the partition has. Its fields are asked
    /// for them: a partition is handed out to change, see
    /// [`FileObject::gpt_mut`], and few file objects describe one.
    fn stated_features(&self) -> Features {
        FileObject::FEATURE_FIELDS
            .into_iter()
            .filter(|(field, _)| self.has_feature_field(*field))
            .fold(Features::NONE, |features, (_, feature)| features | feature)
    }

    /// Takes away `field`, one of the fields of a partition among
    /// [`FileObject::FEATURE_FIELDS`], as its setter does with None.
    fn take_feature_field(&mut self, field: Field) {
        match field {
            Field::GptFlagGrowFileSystem => self.set_flag_grow_file_system(None),
            Field::GptFlagNoAuto => self.set_flag_no_auto(None),
            Field::GptFlags => self.set_flags(None),
            Field::GptLabel => self.set_label(None),
            Field::GptTypeUuid => self.set_type_uuid(None),
            Field::GptUuid => self.set_uuid(None),
            _ => {}
        }
    }
}

/// A set of flags of one kind that the specification has a field for each:
/// [`DosFlags`] and [`InodeFlags`]. [`FlagStates`] says the states of the
/// flags of one kind.
pub(crate) trait FlagSet:
    Copy + Default + PartialEq + BitAnd<Output = Self> + BitOr<Output = Self> + Not<Output = Self> + 'static
{
    /// Every single flag with its field and the feature that records it, in
    /// the order of the names of the fields.
    const FIELDS: &'static [(Self, Field, Features)];

    /// The flag `field` is the field of.
    fn from_field(field: Field) -> Option<Self> {
        Self::FIELDS
            .iter()
            .find(|&&(_, flag_field, _)| flag_field == field)
            .map(|&(flag, _, _)| flag)
    }

    /// The flags an object of the type `inode_type` may have: every one on
    /// a regular file or a directory, none on any other file.
    fn permitted(inode_type: InodeType) -> Self {
        // The default is no flag, so its complement is every flag.
        let none = Self::default();
        match inode_type {
            InodeType::Regular | InodeType::Directory => !none,
            _ => none,
        }
    }

    /// The flags `features` records.
    fn recorded_by(features: Features) -> Self {
        Self::FIELDS
            .iter()
            .filter(|&&(_, _, feature)| features.contains(feature))
            .fold(Self::default(), |flags, &(flag, _, _)| flags | flag)
    }
}

/// What [`DosFlags`] and [`InodeFlags`] both have besides their flags:
/// `contains()`, `without()`, the operators of sets and a `Debug` that
/// lists the fields of the flags.
macro_rules! flag_set {
    ($flags:ident) => {
        impl $flags {
            /// Whether every flag of `flags` is among these.
            pub(crate) const fn contains(self, flags: $flags) -> bool {
                self.0 & flags.0 == flags.0
            }

            /// These flags without those of `flags`.
            #[must_use]
            pub(crate) const fn without(self, flags: $flags) -> $flags {
                $flags(self.0 & !flags.0)
            }

            /// The flags as bits, as the manifest builder keeps them while
            /// it sorts.
            pub(crate) const fn bits(self) -> u8 {
                self.0
            }

            /// The flags the bits `bits` are, if each is the bit of a
            /// flag.
            pub(crate) const fn from_bits(bits: u8) -> Option<$flags> {
                if bits & !$flags::ALL.0 == 0 {
                    Some($flags(bits))
                } else {
                    None
                }
            }
        }

        impl BitOr for $flags {
            type Output = $flags;

            fn bitor(self, other: $flags) -> $flags {
                $flags(self.0 | other.0)
            }
        }

        impl BitAnd for $flags {
            type Output = $flags;

            fn bitand(self, other: $flags) -> $flags {
                $flags(self.0 & other.0)
            }
        }

        impl Not for $flags {
            type Output = $flags;

            /// The flags of this kind that are not among these.
            fn not(self) -> $flags {
                $flags::ALL.without(self)
            }
        }

        impl fmt::Debug for $flags {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($flags), "("))?;
                let fields = $flags::FIELDS.iter().filter(|(flag, _, _)| self.contains(*flag));
                for (i, (_, field, _)) in fields.enumerate() {
                    if i > 0 {
                        f.write_str(" | ")?;
                    }
                    f.write_str(field.as_str())?;
                }
                f.write_str(")")
            }
        }
    };
}

/// The DOS attributes the specification has a field for, one each: hidden,
/// system and archive.
///
/// They are the attributes of FAT, of exFAT and of file systems like them.
/// The read-only attribute has no field of its own. `readOnly` stands for
/// it, see [`InodeAttributes::read_only()`]. Only regular files and
/// directories have DOS attributes, and the root directory has none: the
/// root directory of FAT has no directory entry to keep them in.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct DosFlags(u8);

impl DosFlags {
    /// `flagHidden`: the DOS attribute `ATTR_HIDDEN`.
    pub(crate) const HIDDEN: DosFlags = DosFlags(1 << 0);
    /// `flagSystem`: the DOS attribute `ATTR_SYSTEM`.
    pub(crate) const SYSTEM: DosFlags = DosFlags(1 << 1);
    /// `flagArchive`: the DOS attribute `ATTR_ARCHIVE`.
    pub(crate) const ARCHIVE: DosFlags = DosFlags(1 << 2);

    /// Every DOS attribute.
    pub(crate) const ALL: DosFlags = DosFlags(DosFlags::HIDDEN.0 | DosFlags::SYSTEM.0 | DosFlags::ARCHIVE.0);
}

impl FlagSet for DosFlags {
    const FIELDS: &'static [(DosFlags, Field, Features)] = &[
        (DosFlags::ARCHIVE, Field::FlagArchive, Features::FLAG_ARCHIVE),
        (DosFlags::HIDDEN, Field::FlagHidden, Features::FLAG_HIDDEN),
        (DosFlags::SYSTEM, Field::FlagSystem, Features::FLAG_SYSTEM),
    ];
}

flag_set!(DosFlags);

/// The Linux inode flags the specification has a field for, one each:
/// some of those `chattr(1)` changes.
///
/// Only regular files and directories have them, the root directory among
/// them.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct InodeFlags(u8);

impl InodeFlags {
    /// `flagAppendOnly`: the inode flag `FS_APPEND_FL`.
    pub(crate) const APPEND_ONLY: InodeFlags = InodeFlags(1 << 0);
    /// `flagImmutable`: the inode flag `FS_IMMUTABLE_FL`.
    pub(crate) const IMMUTABLE: InodeFlags = InodeFlags(1 << 1);
    /// `flagNoAtime`: the inode flag `FS_NOATIME_FL`.
    pub(crate) const NO_ATIME: InodeFlags = InodeFlags(1 << 2);
    /// `flagNoCow`: the inode flag `FS_NOCOW_FL`.
    pub(crate) const NO_COW: InodeFlags = InodeFlags(1 << 3);
    /// `flagNoDump`: the inode flag `FS_NODUMP_FL`.
    pub(crate) const NO_DUMP: InodeFlags = InodeFlags(1 << 4);

    /// Every inode flag.
    pub(crate) const ALL: InodeFlags = InodeFlags(
        InodeFlags::APPEND_ONLY.0
            | InodeFlags::IMMUTABLE.0
            | InodeFlags::NO_ATIME.0
            | InodeFlags::NO_COW.0
            | InodeFlags::NO_DUMP.0,
    );
}

impl FlagSet for InodeFlags {
    const FIELDS: &'static [(InodeFlags, Field, Features)] = &[
        (
            InodeFlags::APPEND_ONLY,
            Field::FlagAppendOnly,
            Features::FLAG_APPEND_ONLY,
        ),
        (InodeFlags::IMMUTABLE, Field::FlagImmutable, Features::FLAG_IMMUTABLE),
        (InodeFlags::NO_ATIME, Field::FlagNoAtime, Features::FLAG_NO_ATIME),
        (InodeFlags::NO_COW, Field::FlagNoCow, Features::FLAG_NO_COW),
        (InodeFlags::NO_DUMP, Field::FlagNoDump, Features::FLAG_NO_DUMP),
    ];
}

flag_set!(InodeFlags);

/// What an object says about the flags of one kind, [`DosFlags`] or
/// [`InodeFlags`]: which of them it states, which of those are set, and
/// which a reader filled in. Nothing is known about the others. The
/// objects give one getter and one setter for each flag, which go through
/// [`FlagStates::get`] and [`FlagStates::put`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct FlagStates<F> {
    /// The flags the object states.
    pub(crate) stated: F,
    /// Of those, the flags that are set. [`FlagStates::put`] keeps them
    /// among those it states.
    pub(crate) set: F,
    /// Of those stated, the flags a reader filled in, see [`FilledIn`].
    /// They are cleared, and the record of the object does not have them.
    pub(crate) filled: F,
}

impl<F: FlagSet> FlagStates<F> {
    /// Whether `flag` is set, cleared, or not known.
    pub(crate) fn get(self, flag: F) -> Option<bool> {
        ((self.stated & flag) == flag).then_some((self.set & flag) == flag)
    }

    /// States `flag` as set or cleared, or as not known. A flag a reader
    /// filled in is one the object states from then on.
    pub(crate) fn put(&mut self, flag: F, state: Option<bool>) {
        self.stated = self.stated & !flag;
        self.set = self.set & !flag;
        self.filled = self.filled & !flag;
        if let Some(set) = state {
            self.stated = self.stated | flag;
            if set {
                self.set = self.set | flag;
            }
        }
    }

    /// Keeps what the object says about `flags` and takes away what it
    /// says about every other flag, also where a reader filled it in:
    /// nothing is known about those then.
    fn retain(&mut self, flags: F) {
        self.stated = self.stated & flags;
        self.set = self.set & flags;
        self.filled = self.filled & flags;
    }

    /// The flags the record of the object gives: those it states but a
    /// reader did not fill in.
    fn given(&self) -> F {
        self.stated & !self.filled
    }

    /// The fields of the flags the record of the object gives, each with
    /// the feature that records it.
    pub(crate) fn feature_fields(&self) -> impl Iterator<Item = (Field, Features)> + '_ {
        let given = self.given();
        F::FIELDS
            .iter()
            .filter(move |(flag, _, _)| (given & *flag) == *flag)
            .map(|&(_, field, feature)| (field, feature))
    }

    /// The field of the first flag the record gives that an object of the
    /// type `inode_type` cannot have. The flags given are held against those
    /// the type permits all at once, and the fields are only looked through
    /// to name the first flag that is not permitted.
    pub(crate) fn unpermitted_field(&self, inode_type: InodeType) -> Option<Field> {
        let unpermitted = self.given() & !F::permitted(inode_type);
        if unpermitted == F::default() {
            return None;
        }
        F::FIELDS
            .iter()
            .find(|&&(flag, _, _)| (unpermitted & flag) == flag)
            .map(|&(_, field, _)| field)
    }

    /// Fills in what `features`, which a manifest records, say about the
    /// flags an object of the type `inode_type` does not state: a flag the
    /// manifest records is cleared, and noted as filled in.
    pub(crate) fn fill_in(&mut self, features: Features, inode_type: InodeType) {
        let filled = F::recorded_by(features) & F::permitted(inode_type) & !self.stated;
        self.stated = self.stated | filled;
        self.filled = self.filled | filled;
    }

    /// The fields of the flags a reader filled in.
    pub(crate) fn filled_in(&self) -> FilledIn {
        F::FIELDS
            .iter()
            .filter(|&&(flag, _, _)| (self.filled & flag) == flag)
            .fold(FilledIn::default(), |mut filled_in, &(_, field, _)| {
                filled_in.insert(field);
                filled_in
            })
    }

    /// Whether `other` says the same of every flag: set, cleared or not
    /// known. Which flags a reader filled in does not count.
    pub(crate) fn eq_ignore_filled_in(&self, other: &FlagStates<F>) -> bool {
        // Every field is named, so that a new field breaks the build here
        // until it is compared.
        let FlagStates { stated, set, filled: _ } = self;
        *stated == other.stated && *set == other.set
    }
}

/// The features an object states with the fields it has, see
/// [`FileObject::stated_features`]. Whatever gives the object a field or
/// takes one away keeps them in step with the fields, so that they are read
/// and not gathered from the fields. A new object states none, where the
/// default of [`Features`] is [`Features::DEFAULT`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StatedFeatures(Features);

impl Default for StatedFeatures {
    fn default() -> StatedFeatures {
        StatedFeatures(Features::NONE)
    }
}

impl StatedFeatures {
    /// States `feature` where `stated` says that the object has a field of
    /// it, and takes it back where it has none.
    fn put(&mut self, feature: Features, stated: bool) {
        self.0 = if stated {
            self.0.union(feature)
        } else {
            self.0.without(feature)
        };
    }

    /// States the features of the flags `states` gives, and takes back
    /// those of the other flags of their kind.
    fn put_flags<F: FlagSet>(&mut self, states: &FlagStates<F>) {
        let given = states.given();
        for &(flag, _, feature) in F::FIELDS {
            self.put(feature, (given & flag) == flag);
        }
    }
}

/// The fields of an object of a manifest that a reader filled in, which
/// the record of the object does not have: the sizes and hashes that
/// follow from other fields, `readOnly` and the flags, which are false
/// where the manifest records their features, `extendedAttributes`, which
/// lists none where the manifest records `user-xattr`, the two flags of a
/// partition, which are false, `gptFlags`, which has only those flags set
/// whose fields are true, see [`GptPartition`], and `fsLabel`, which is
/// empty. A writer leaves them out, and the checks of an object take a
/// filled-in `readOnly`, flag, `gptFlags` or `extendedAttributes` for one
/// that is not there.
///
/// The `size`, the `sha256` and the DOS attributes of a [`FileObject`],
/// the sizes and hashes of a [`ContentsObject`], the `readOnly`, the inode
/// flags and the `extendedAttributes` of [`InodeAttributes`], `gptFlags`,
/// `gptFlagNoAuto` and `gptFlagGrowFileSystem` of a [`GptPartition`] and
/// `fsLabel` of a [`FileSystemIdentity`] can be filled in.
/// [`FileObject::filled_in()`], [`RootObject::filled_in()`],
/// [`ContentsObject::filled_in()`] and [`InodeAttributes::filled_in()`]
/// say which were.
///
/// A value that is set is not one a reader filled in. A value that the
/// sizes and hashes of the same object follow from also drops those that
/// a reader filled in when it is set: they are None then. These are the
/// size and the hash of a file object, and the sizes, the hashes, the
/// encoding and the location of a contents object. A file object fills in
/// again what follows from its type, its size, its hash and its contents
/// objects when any of them is set, see [`FileObject::set_contents`].
/// [`FileObject::retain_features`] takes away a size and a hash that
/// follow along with their features, and fills in nothing. A contents
/// object fills them in again once it is set on a file object, and the
/// next reader of the manifest does. A `gptFlags` that a reader filled in
/// follows from `readOnly`, `gptFlagNoAuto` and `gptFlagGrowFileSystem` as
/// the record has them, and stays as it is when they are set later. The
/// writer leaves it out, and the next reader of the manifest fills it in
/// again from them. [`FileObject::retain_features`] takes it from them as
/// they are before any of them goes, and states it where one that goes is
/// true.
///
/// `==` of the objects compares these marks too. Equal objects are the
/// same record, and a writer writes or refuses them alike. An object with a
/// value a reader filled in is not equal to one with the same value set.
/// [`FileObject::eq_ignore_filled_in`], [`RootObject::eq_ignore_filled_in`],
/// [`InodeAttributes::eq_ignore_filled_in`],
/// [`ContentsObject::eq_ignore_filled_in`],
/// [`GptPartition::eq_ignore_filled_in`] and
/// [`FileSystemIdentity::eq_ignore_filled_in`] compare the values alone.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct FilledIn(u32);

impl FilledIn {
    /// The fields that can be filled in, in the order of their bits.
    const FIELDS: [Field; 20] = [
        Field::Size,
        Field::Sha256,
        Field::EncodedSize,
        Field::EncodedSha256,
        Field::OriginalSize,
        Field::OriginalSha256,
        Field::ReadOnly,
        Field::ExtendedAttributes,
        Field::FlagAppendOnly,
        Field::FlagArchive,
        Field::FlagHidden,
        Field::FlagImmutable,
        Field::FlagNoAtime,
        Field::FlagNoCow,
        Field::FlagNoDump,
        Field::FlagSystem,
        Field::GptFlags,
        Field::GptFlagNoAuto,
        Field::GptFlagGrowFileSystem,
        Field::FsLabel,
    ];

    /// The bit of `field`, none for one that cannot be filled in.
    fn bit(field: Field) -> u32 {
        FilledIn::FIELDS
            .iter()
            .position(|&fillable| fillable == field)
            .map_or(0, |at| 1 << at)
    }

    /// Whether `field` was filled in.
    pub fn contains(self, field: Field) -> bool {
        self.0 & FilledIn::bit(field) != 0
    }

    /// Whether no field was filled in.
    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The fields that were filled in.
    pub fn iter(self) -> impl Iterator<Item = Field> {
        FilledIn::FIELDS.into_iter().filter(move |&field| self.contains(field))
    }

    /// Notes that `field` was filled in, if it is one that can be.
    pub(crate) fn insert(&mut self, field: Field) {
        self.0 |= FilledIn::bit(field);
    }

    /// Notes that `field` was not filled in, for a value that was set
    /// since.
    pub(crate) fn remove(&mut self, field: Field) {
        self.0 &= !FilledIn::bit(field);
    }

    /// The fields that either this or `other` notes, such as those of an
    /// object and those of its inode attributes.
    pub(crate) const fn union(self, other: FilledIn) -> FilledIn {
        FilledIn(self.0 | other.0)
    }

    /// The marks as bits, one for each field that can be filled in, as the
    /// manifest builder keeps them while it sorts.
    pub(crate) const fn bits(self) -> u32 {
        self.0
    }

    /// The marks the bits `bits` are.
    pub(crate) const fn from_bits(bits: u32) -> FilledIn {
        FilledIn(bits)
    }
}

impl fmt::Debug for FilledIn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FilledIn(")?;
        for (i, field) in self.iter().enumerate() {
            if i > 0 {
                f.write_str(" | ")?;
            }
            f.write_str(field.as_str())?;
        }
        f.write_str(")")
    }
}

/// The 32-bit volume serial number of a FAT or exFAT file system, the
/// field `fatSerial`. It is written as FAT tools show it: two groups of
/// four hexadecimal digits, the upper 16 bits first, `1234-ABCD`.
///
/// ```
/// use uapi16::FatSerial;
///
/// let serial: FatSerial = "1234-abcd".parse()?;
/// assert_eq!(serial, FatSerial::new(0x1234_abcd));
/// assert_eq!(serial.get(), 0x1234_abcd);
/// assert_eq!(serial.to_string(), "1234-ABCD");
/// # Ok::<(), uapi16::InvalidValue>(())
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct FatSerial(pub(crate) u32);

impl FatSerial {
    /// The hexadecimal digits of each group.
    const GROUP_DIGITS: usize = 4;
    /// The bits of each group.
    const GROUP_BITS: u32 = 16;
    /// What separates the groups.
    const SEPARATOR: char = '-';
    /// The radix of the digits.
    const HEX: u32 = 16;

    /// The serial number with the 32 bits `serial`.
    pub const fn new(serial: u32) -> FatSerial {
        FatSerial(serial)
    }

    /// The 32 bits of the serial number.
    pub const fn get(self) -> u32 {
        self.0
    }

    /// The serial number the specification derives from a file system
    /// UUID: its first four bytes. A FAT or exFAT file system takes it from
    /// `fsUUID` where the root has no `fatSerial`.
    ///
    /// ```
    /// use uapi16::{FatSerial, Uuid};
    ///
    /// let uuid: Uuid = "1234abcd-5678-4ef0-9abc-def012345678".parse()?;
    /// assert_eq!(FatSerial::from_uuid(&uuid), FatSerial::new(0x1234_abcd));
    /// # Ok::<(), uapi16::InvalidValue>(())
    /// ```
    pub fn from_uuid(uuid: &Uuid) -> FatSerial {
        let [a, b, c, d, ..] = *uuid.as_bytes();
        FatSerial(u32::from_be_bytes([a, b, c, d]))
    }
}

impl fmt::Debug for FatSerial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FatSerial({:#x})", self.0)
    }
}

impl fmt::Display for FatSerial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:04X}{}{:04X}",
            self.0 >> FatSerial::GROUP_BITS,
            FatSerial::SEPARATOR,
            self.0 & u32::from(u16::MAX)
        )
    }
}

impl FromStr for FatSerial {
    type Err = InvalidValue;

    fn from_str(text: &str) -> Result<FatSerial, InvalidValue> {
        let invalid = || InvalidValue::with_text("a FAT volume serial number", text);
        let group = |digits: &str| {
            // from_str_radix would also take a sign.
            if digits.len() != FatSerial::GROUP_DIGITS || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(invalid());
            }
            u32::from_str_radix(digits, FatSerial::HEX).map_err(|_| invalid())
        };
        let (upper, lower) = text.split_once(FatSerial::SEPARATOR).ok_or_else(invalid)?;
        Ok(FatSerial((group(upper)? << FatSerial::GROUP_BITS) | group(lower)?))
    }
}

/// The identity of the file system the file objects of a manifest are
/// placed in: the fields `fsUUID`, `fsLabel` and `fatSerial`, which only
/// the root file object has. Where the manifest records `fs-label` and the
/// root has no `fsLabel`, a reader fills in the empty label, which says the
/// file system has none, see [`FilledIn`].
///
/// `==` compares whether a reader filled in the label as well, as it does
/// for a [`FileObject`]. [`FileSystemIdentity::eq_ignore_filled_in`]
/// compares the values alone.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct FileSystemIdentity {
    pub(crate) uuid: Option<Uuid>,
    pub(crate) label: Option<String>,
    pub(crate) fat_serial: Option<FatSerial>,
    /// Whether a reader filled in the label.
    pub(crate) filled_in: FilledIn,
}

impl FileSystemIdentity {
    /// `fsUUID`: the UUID of the file system.
    pub fn uuid(&self) -> Option<Uuid> {
        self.uuid
    }

    /// Sets `fsUUID`.
    pub fn set_uuid(&mut self, uuid: Option<Uuid>) {
        self.uuid = uuid;
    }

    /// `fsLabel`: the label of the file system, see
    /// [`FileSystemIdentity::is_valid_label`].
    pub fn label(&self) -> Option<&str> {
        self.label.as_deref()
    }

    /// Sets `fsLabel`.
    pub fn set_label(&mut self, label: Option<String>) {
        self.label = label;
        self.filled_in.remove(Field::FsLabel);
    }

    /// Whether `other` has the same values, whichever a reader filled in.
    /// `==` compares whether a reader filled in the label as well.
    pub fn eq_ignore_filled_in(&self, other: &FileSystemIdentity) -> bool {
        // Every field is named, so that a new field breaks the build here
        // until it is compared.
        let FileSystemIdentity {
            uuid,
            label,
            fat_serial,
            filled_in: _,
        } = self;
        *uuid == other.uuid && *label == other.label && *fat_serial == other.fat_serial
    }

    /// `fatSerial`: the volume serial number of a FAT or exFAT file system.
    pub fn fat_serial(&self) -> Option<FatSerial> {
        self.fat_serial
    }

    /// Sets `fatSerial`.
    pub fn set_fat_serial(&mut self, fat_serial: Option<FatSerial>) {
        self.fat_serial = fat_serial;
    }

    /// Whether `label` can be the label of a file system in a manifest,
    /// in `fsLabel`: a string a manifest can have, without control
    /// characters. A file system can take less than that.
    ///
    /// ```
    /// use uapi16::FileSystemIdentity;
    ///
    /// assert!(FileSystemIdentity::is_valid_label("ESP"));
    /// assert!(FileSystemIdentity::is_valid_label("A.B \u{e9}"));
    /// assert!(!FileSystemIdentity::is_valid_label("a\tb"));
    /// assert!(!FileSystemIdentity::is_valid_label("a\u{fffe}"));
    /// ```
    pub fn is_valid_label(label: &str) -> bool {
        STRING_RULES.admits(label) && !label.chars().any(char::is_control)
    }

    /// Whether it says nothing.
    pub fn is_empty(&self) -> bool {
        self.uuid.is_none() && self.label.is_none() && self.fat_serial.is_none()
    }
}

/// The location of a contents object: where it says the data is. It names
/// at most one.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum ContentsLocation {
    /// Neither `file`, `url` nor `literal` is given: the data is in the
    /// file of the object's own name, next to the manifest.
    #[default]
    Implied,
    /// `file`: the data is in this file next to the manifest. It can be one
    /// that belongs to the manifest, which no file object can name.
    File(FilePathBuf),
    /// `url`: the data is at this URL. The specification has http and https
    /// URLs alone, but a reader and a writer take a URL of any scheme, an
    /// absolute URI, and a consumer refuses what it can't fetch.
    Url(String),
    /// `literal`: the data is in the manifest, and here.
    Literal(Vec<u8>),
}

/// A contents object: one place the data of a file object can be taken
/// from, and how it is stored there.
///
/// The data can be stored in an encoding, such as gzip. The encoded sizes
/// and hashes are those of the data as it is stored, the original ones
/// those of the decoded data. The file object's data is the part of the
/// decoded data that starts at `offset`.
///
/// `==` compares which values a reader filled in as well, see
/// [`FilledIn`]. [`ContentsObject::eq_ignore_filled_in`] compares the
/// values alone. Both compare the values of extension fields by the
/// equivalence of the specification, see [`ExtensionValue`]. The fields
/// this crate knows compare by what they hold instead: a hash written in
/// either case is one hash, and so is a literal in either alphabet of
/// Base64, which the specification calls two values.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ContentsObject {
    pub(crate) location: ContentsLocation,
    /// The header fields. A value can carry a credential, so it is
    /// overwritten with zeroes when it goes away.
    pub(crate) http_headers: HeaderList,
    pub(crate) encoding: Option<String>,
    pub(crate) encoded_size: Option<u64>,
    pub(crate) encoded_sha256: Option<Sha256>,
    pub(crate) original_size: Option<u64>,
    pub(crate) original_sha256: Option<Sha256>,
    pub(crate) offset: u64,
    /// The sizes and hashes a reader filled in.
    pub(crate) filled_in: FilledIn,
    pub(crate) extensions: Extensions,
}

impl ContentsObject {
    /// A contents object for data from the location `location`, stored as
    /// it is.
    pub fn new(location: ContentsLocation) -> ContentsObject {
        ContentsObject {
            location,
            ..ContentsObject::default()
        }
    }

    /// The data the manifest carries itself, if this is where the data
    /// is.
    pub fn literal(&self) -> Option<&[u8]> {
        match &self.location {
            ContentsLocation::Literal(data) => Some(data),
            _ => None,
        }
    }

    /// The file next to the manifest the data is in, if `file` names one.
    pub fn file(&self) -> Option<&FilePath> {
        match &self.location {
            ContentsLocation::File(path) => Some(path),
            _ => None,
        }
    }

    /// The URL the data is at, if this is where the data is.
    pub fn url(&self) -> Option<&str> {
        match &self.location {
            ContentsLocation::Url(url) => Some(url),
            _ => None,
        }
    }

    /// `file`, `url` or `literal`: where the data is.
    pub fn location(&self) -> &ContentsLocation {
        &self.location
    }

    /// Sets `file`, `url` or `literal`, and drops what a reader filled in.
    pub fn set_location(&mut self, location: ContentsLocation) {
        self.drop_filled_in();
        self.location = location;
    }

    /// `file`, `url` or `literal`, moved out of the contents object, such
    /// as the data of a literal.
    pub fn into_location(self) -> ContentsLocation {
        self.location
    }

    /// `httpHeaders`: the header fields of the HTTP requests for the data
    /// at `url`, by name, in the order the manifest lists them.
    ///
    /// A value can carry a credential, such as the token of an
    /// `Authorization` field. So the contents object overwrites the copy it
    /// keeps with zeroes when that goes away: when the object is dropped,
    /// and when a setter replaces it. Its Debug shows none of it. Copies
    /// elsewhere are not overwritten: those of the caller, those in the
    /// buffers a [`Reader`](crate::Reader) reads a manifest into and in
    /// those of its JSON parser, what a [`Writer`](crate::Writer) writes,
    /// and the records a [`ManifestWriter`](crate::ManifestWriter) sorts.
    pub fn http_headers(&self) -> impl ExactSizeIterator<Item = (&str, &str)> {
        self.http_headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
    }

    /// Sets `httpHeaders`. A name that comes twice, whatever its case, as
    /// [`ContentsObject::add_http_header`] finds a field of a name, fails
    /// with [`ErrorKind::InvalidArgument`], and the object stays as it is.
    /// The values the object had are overwritten with zeroes, and so are
    /// those of a call that fails.
    pub fn set_http_headers(&mut self, headers: Vec<(String, String)>) -> Result<(), Error> {
        let headers = headers
            .into_iter()
            .map(|(name, value)| (name, WipedString::from(value)));
        self.set_wiped_http_headers(headers.collect())
    }

    /// What [`ContentsObject::set_http_headers`] does, with values that
    /// are wiped already, as the C API copies them.
    pub(crate) fn set_wiped_http_headers(&mut self, headers: Vec<(String, WipedString)>) -> Result<(), Error> {
        let names = headers.iter().map(|(name, _)| name.as_str());
        if let Some(name) = ContentsObject::name_given_twice(names) {
            let message = format!("HTTP header field '{}' is given twice", name.escape_debug());
            return Err(Error::new(ErrorKind::InvalidArgument, message).at(Field::HttpHeaders));
        }
        self.http_headers = HeaderList::from(headers);
        Ok(())
    }

    /// The first of the names `names` that comes again, whatever its case,
    /// as [`ContentsObject::add_http_header`] finds a field of a name.
    pub(crate) fn name_given_twice<'a>(names: impl IntoIterator<Item = &'a str>) -> Option<&'a str> {
        let mut seen = BTreeSet::new();
        names.into_iter().find(|name| !seen.insert(name.to_ascii_lowercase()))
    }

    /// Adds the header field `name` with the value `value` to
    /// `httpHeaders`, after those it has, or gives the field of that name,
    /// whatever its case, the name `name` and the value `value` where the
    /// object has it already. The value it had is overwritten with zeroes.
    pub fn add_http_header(&mut self, name: String, value: String) {
        self.add_http_header_numbered(name, WipedString::from(value));
    }

    /// What [`ContentsObject::add_http_header`] does, with a value that is
    /// wiped already, as the C API copies it. Returns the number of the
    /// field that has the value now, counting from 0.
    pub(crate) fn add_http_header_numbered(&mut self, name: String, value: WipedString) -> usize {
        self.http_headers.add(name, value)
    }

    /// `encoding`: the HTTP content coding the data is stored in, in
    /// lower case. None is no encoding.
    pub fn encoding(&self) -> Option<&str> {
        self.encoding.as_deref()
    }

    /// Sets `encoding`, and drops what a reader filled in.
    pub fn set_encoding(&mut self, encoding: Option<String>) {
        self.drop_filled_in();
        self.encoding = encoding;
    }

    /// `encodedSize`: the size of the data as it is stored. A manifest has
    /// any but `u64::MAX`.
    pub fn encoded_size(&self) -> Option<u64> {
        self.encoded_size
    }

    /// Sets `encodedSize`, and drops what a reader filled in.
    pub fn set_encoded_size(&mut self, size: Option<u64>) {
        self.drop_filled_in();
        self.encoded_size = size;
    }

    /// `encodedSha256`: the hash of the data as it is stored.
    pub fn encoded_sha256(&self) -> Option<Sha256> {
        self.encoded_sha256
    }

    /// Sets `encodedSha256`, and drops what a reader filled in.
    pub fn set_encoded_sha256(&mut self, sha256: Option<Sha256>) {
        self.drop_filled_in();
        self.encoded_sha256 = sha256;
    }

    /// `originalSize`: the size of the decoded data. A manifest has any but
    /// `u64::MAX`.
    pub fn original_size(&self) -> Option<u64> {
        self.original_size
    }

    /// Sets `originalSize`, and drops what a reader filled in.
    pub fn set_original_size(&mut self, size: Option<u64>) {
        self.drop_filled_in();
        self.original_size = size;
    }

    /// `originalSha256`: the hash of the decoded data.
    pub fn original_sha256(&self) -> Option<Sha256> {
        self.original_sha256
    }

    /// Sets `originalSha256`, and drops what a reader filled in.
    pub fn set_original_sha256(&mut self, sha256: Option<Sha256>) {
        self.drop_filled_in();
        self.original_sha256 = sha256;
    }

    /// `offset`: where the file object's data starts in the decoded data.
    pub fn offset(&self) -> u64 {
        self.offset
    }

    /// Sets `offset`.
    pub fn set_offset(&mut self, offset: u64) {
        self.offset = offset;
    }

    /// The extension fields: the fields a vendor adds, with their values,
    /// in the order of their names, see [`ExtensionName`]. A contents object
    /// has the extension fields it has, maybe none.
    pub fn extensions(&self) -> impl ExactSizeIterator<Item = (&ExtensionName, &ExtensionValue)> {
        self.extensions.iter()
    }

    /// The value of the extension field `name`, if the object has one. A
    /// name that is no extension name has none.
    pub fn extension_value(&self, name: &str) -> Option<&ExtensionValue> {
        self.extensions.get(name)
    }

    /// Sets the extension fields to `extensions`, in place of those the
    /// object has. An empty map takes them all away.
    pub fn set_extensions(&mut self, extensions: BTreeMap<ExtensionName, ExtensionValue>) {
        self.extensions.set(extensions);
    }

    /// Adds the extension field `name` with the value `value`, or gives the
    /// field of that name that value where the object has it, and returns
    /// the value it had, like [`BTreeMap::insert`].
    pub fn add_extension(&mut self, name: ExtensionName, value: ExtensionValue) -> Option<ExtensionValue> {
        self.extensions.add(name, value)
    }

    /// The sizes and hashes a reader filled in, see [`FilledIn`].
    pub fn filled_in(&self) -> FilledIn {
        self.filled_in
    }

    /// Whether `other` has the same values: what the getters return. Unlike
    /// `==` it leaves out which values a reader filled in, see
    /// [`FilledIn`].
    pub fn eq_ignore_filled_in(&self, other: &ContentsObject) -> bool {
        // Every field is named, so that a new field breaks the build here
        // until it is compared.
        let ContentsObject {
            location,
            http_headers,
            encoding,
            encoded_size,
            encoded_sha256,
            original_size,
            original_sha256,
            offset,
            filled_in: _,
            extensions,
        } = self;
        *location == other.location
            && *http_headers == other.http_headers
            && *encoding == other.encoding
            && *encoded_size == other.encoded_size
            && *encoded_sha256 == other.encoded_sha256
            && *original_size == other.original_size
            && *original_sha256 == other.original_sha256
            && *offset == other.offset
            && *extensions == other.extensions
    }

    /// Drops the sizes and hashes a reader filled in, which follow from the
    /// other fields: they are None, and none is noted as filled in.
    fn drop_filled_in(&mut self) {
        let filled_in = std::mem::take(&mut self.filled_in);
        if filled_in.contains(Field::EncodedSize) {
            self.encoded_size = None;
        }
        if filled_in.contains(Field::EncodedSha256) {
            self.encoded_sha256 = None;
        }
        if filled_in.contains(Field::OriginalSize) {
            self.original_size = None;
        }
        if filled_in.contains(Field::OriginalSha256) {
            self.original_sha256 = None;
        }
    }
}

/// The header fields of a contents object, in their order, and where the
/// field of each name is, whatever its case. They compare and show as the
/// fields alone.
#[derive(Clone, Default)]
pub(crate) struct HeaderList {
    fields: Vec<(String, WipedString)>,
    /// Where in `fields` the field of each name is, by the name in lower
    /// case, so that an add does not go through all of them. The first add
    /// makes it, and every add keeps it in step from then on: fields that
    /// no add changes, such as those a reader reads, go without.
    positions: Option<HashMap<String, usize>>,
}

impl HeaderList {
    /// Adds the field `name` with the value `value` after the others, or
    /// gives the field of that name, whatever its case, the name `name` and
    /// the value `value` where there is one. The value it had is
    /// overwritten with zeroes. Returns the number of the field.
    fn add(&mut self, name: String, value: WipedString) -> usize {
        let positions = self.positions.get_or_insert_with(|| {
            let mut positions = HashMap::with_capacity(self.fields.len());
            for (at, (name, _)) in self.fields.iter().enumerate() {
                // The first field of a name is the one an add finds.
                positions.entry(name.to_ascii_lowercase()).or_insert(at);
            }
            positions
        });
        match positions.entry(name.to_ascii_lowercase()) {
            Entry::Occupied(at) => {
                let at = *at.get();
                self.fields[at] = (name, value);
                at
            }
            Entry::Vacant(at) => {
                at.insert(self.fields.len());
                self.fields.push((name, value));
                self.fields.len() - 1
            }
        }
    }
}

impl From<Vec<(String, WipedString)>> for HeaderList {
    fn from(fields: Vec<(String, WipedString)>) -> HeaderList {
        HeaderList {
            fields,
            positions: None,
        }
    }
}

impl Deref for HeaderList {
    type Target = [(String, WipedString)];

    fn deref(&self) -> &[(String, WipedString)] {
        &self.fields
    }
}

impl PartialEq for HeaderList {
    fn eq(&self, other: &HeaderList) -> bool {
        self.fields == other.fields
    }
}

impl Eq for HeaderList {}

impl fmt::Debug for HeaderList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.fields, f)
    }
}

/// The inode attributes of a file: its access mode, its owner, its
/// modification time and extended attributes, whether it is read-only and
/// its Linux inode flags.
///
/// They are what a file is as an inode rather than as an entry of a
/// directory. A [`FileObject`] has them for its file and the
/// [`RootObject`] for the root directory. The specification calls them so
/// where a directory is described twice: by the file object of the
/// manifest it is in and by the root file object of a sub-manifest of its
/// own.
///
/// The Linux inode flags the specification has, some of those
/// `chattr(1)` changes, have a field each, such as `flagImmutable`. Only
/// regular files and directories have them, the root directory among
/// them.
///
/// `==` compares which values a reader filled in as well, see
/// [`FilledIn`]. [`InodeAttributes::eq_ignore_filled_in`] compares the
/// values alone.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct InodeAttributes {
    mode: Option<Mode>,
    uid: Option<u32>,
    gid: Option<u32>,
    user_name: Option<Box<str>>,
    group_name: Option<Box<str>>,
    mtime_nsec: Option<u64>,
    /// The extended attributes by their names. A map lists them all, so an
    /// empty one says the file has none. Few files have any, and the box
    /// keeps the attributes of the others small.
    #[allow(clippy::box_collection)]
    user_xattrs: Option<Box<BTreeMap<String, Vec<u8>>>>,
    read_only: Option<bool>,
    /// `flagAppendOnly` and the other fields of the inode flags: the
    /// flags the object states.
    flags: FlagStates<InodeFlags>,
    /// `readOnly` and `extendedAttributes`, where a reader filled them in.
    /// `flags` notes the inode flags a reader filled in.
    filled_in: FilledIn,
    /// The features of the fields the attributes have. The fields are
    /// private to this module, so that nothing changes one without what
    /// keeps its feature in step.
    stated: StatedFeatures,
}

impl InodeAttributes {
    /// The fields of the inode attributes that belong to a feature, each
    /// with its feature, in the order of their names. The fields of the
    /// inode flags are in [`InodeFlags::FIELDS`].
    const FEATURE_FIELDS: [(Field, Features); 8] = [
        (Field::ExtendedAttributes, Features::USER_XATTR),
        (Field::Gid, Features::GID),
        (Field::GroupName, Features::GROUP_NAME),
        (Field::MtimeNsec, Features::MTIME),
        (Field::Mode, Features::MODE),
        (Field::ReadOnly, Features::READ_ONLY),
        (Field::Uid, Features::UID),
        (Field::UserName, Features::USER_NAME),
    ];

    /// Whether the attributes have `field`, one of
    /// [`InodeAttributes::FEATURE_FIELDS`].
    fn has_feature_field(&self, field: Field) -> bool {
        match field {
            Field::ExtendedAttributes => self.user_xattrs.is_some() && !self.filled_in.contains(field),
            Field::Gid => self.gid.is_some(),
            Field::GroupName => self.group_name.is_some(),
            Field::MtimeNsec => self.mtime_nsec.is_some(),
            Field::Mode => self.mode.is_some(),
            Field::ReadOnly => self.stated_read_only().is_some(),
            Field::Uid => self.uid.is_some(),
            Field::UserName => self.user_name.is_some(),
            _ => false,
        }
    }

    /// The fields the attributes have that belong to a feature, each with
    /// its feature.
    fn feature_fields(&self) -> impl Iterator<Item = (Field, Features)> + '_ {
        InodeAttributes::FEATURE_FIELDS
            .into_iter()
            .filter(|(field, _)| self.has_feature_field(*field))
            .chain(self.flags.feature_fields())
    }

    /// Takes away `field`, one of [`InodeAttributes::FEATURE_FIELDS`], as
    /// its setter does with None, also where a reader filled it in.
    fn take_feature_field(&mut self, field: Field) {
        match field {
            Field::ExtendedAttributes => self.set_user_xattrs(None),
            Field::Gid => self.set_gid(None),
            Field::GroupName => self.set_group_name(None),
            Field::MtimeNsec => self.set_mtime_nsec(None),
            Field::Mode => self.set_mode(None),
            Field::ReadOnly => self.set_read_only(None),
            Field::Uid => self.set_uid(None),
            Field::UserName => self.set_user_name(None),
            _ => {}
        }
    }

    /// Takes away the fields of every feature that is not in `features`,
    /// those of the inode flags among them, see
    /// [`FileObject::retain_features`].
    fn retain_features(&mut self, features: Features) {
        for (field, feature) in InodeAttributes::FEATURE_FIELDS {
            if !features.contains(feature) {
                self.take_feature_field(field);
            }
        }
        self.flags.retain(InodeFlags::recorded_by(features));
        self.stated.put_flags(&self.flags);
    }

    /// `readOnly` as the record of the object has it: None where a reader
    /// filled it in.
    pub(crate) fn stated_read_only(&self) -> Option<bool> {
        self.read_only.filter(|_| !self.filled_in.contains(Field::ReadOnly))
    }

    /// What the attributes say about the inode flags: which of them they
    /// state, which of those are set and which a reader filled in.
    pub(crate) fn flags(&self) -> FlagStates<InodeFlags> {
        self.flags
    }

    /// Sets what the attributes say about the inode flags.
    pub(crate) fn set_flags(&mut self, states: FlagStates<InodeFlags>) {
        self.flags = states;
        self.stated.put_flags(&self.flags);
    }

    /// States the inode flag `flag` as set or cleared, or as not known, see
    /// [`FlagStates::put`].
    pub(crate) fn put_flag(&mut self, flag: InodeFlags, state: Option<bool>) {
        self.flags.put(flag, state);
        self.stated.put_flags(&self.flags);
    }

    /// `readOnly` and `extendedAttributes`, where a reader filled them in:
    /// the marks the attributes keep themselves, without those of the
    /// inode flags, which [`InodeAttributes::flags`] has.
    pub(crate) fn own_filled_in(&self) -> FilledIn {
        self.filled_in
    }

    /// Notes `readOnly` and `extendedAttributes` as filled in by a reader
    /// where `marks` has them, and as given where it does not.
    pub(crate) fn set_own_filled_in(&mut self, marks: FilledIn) {
        self.filled_in = marks;
        self.stated
            .put(Features::READ_ONLY, self.has_feature_field(Field::ReadOnly));
        self.stated
            .put(Features::USER_XATTR, self.has_feature_field(Field::ExtendedAttributes));
    }

    /// Fills in what `features`, which the manifest records, say about the
    /// attributes a file of the type `inode_type` does not have: an inode
    /// flag the manifest records is cleared, the file is not read-only if
    /// the manifest records `readOnly`, and it has no extended attributes
    /// if the manifest records them. Each is noted as filled in, and what
    /// is filled in states no feature.
    fn fill_in(&mut self, features: Features, inode_type: InodeType) {
        self.flags.fill_in(features, inode_type);
        if features.contains(Features::READ_ONLY) && self.read_only.is_none() {
            self.read_only = Some(false);
            self.filled_in.insert(Field::ReadOnly);
        }
        if features.contains(Features::USER_XATTR) && self.user_xattrs.is_none() {
            self.user_xattrs = Some(Box::default());
            self.filled_in.insert(Field::ExtendedAttributes);
        }
    }

    /// `mode`: the access mode.
    pub fn mode(&self) -> Option<Mode> {
        self.mode
    }

    /// Sets `mode`.
    pub fn set_mode(&mut self, mode: Option<Mode>) {
        self.mode = mode;
        self.stated.put(Features::MODE, mode.is_some());
    }

    /// `uid`: the owning user.
    pub fn uid(&self) -> Option<u32> {
        self.uid
    }

    /// Sets `uid`.
    pub fn set_uid(&mut self, uid: Option<u32>) {
        self.uid = uid;
        self.stated.put(Features::UID, uid.is_some());
    }

    /// `gid`: the owning group.
    pub fn gid(&self) -> Option<u32> {
        self.gid
    }

    /// Sets `gid`.
    pub fn set_gid(&mut self, gid: Option<u32>) {
        self.gid = gid;
        self.stated.put(Features::GID, gid.is_some());
    }

    /// `userName`: the name of the owning user.
    pub fn user_name(&self) -> Option<&str> {
        self.user_name.as_deref()
    }

    /// Sets `userName`.
    pub fn set_user_name(&mut self, name: Option<String>) {
        self.user_name = name.map(String::into_boxed_str);
        self.stated.put(Features::USER_NAME, self.user_name.is_some());
    }

    /// `groupName`: the name of the owning group.
    pub fn group_name(&self) -> Option<&str> {
        self.group_name.as_deref()
    }

    /// Sets `groupName`.
    pub fn set_group_name(&mut self, name: Option<String>) {
        self.group_name = name.map(String::into_boxed_str);
        self.stated.put(Features::GROUP_NAME, self.group_name.is_some());
    }

    /// `mTimeNSec`: the modification time in nanoseconds since the epoch,
    /// see [`InodeAttributes::mtime`]. A manifest has any but `u64::MAX`.
    pub fn mtime_nsec(&self) -> Option<u64> {
        self.mtime_nsec
    }

    /// Sets `mTimeNSec`. Unlike [`InodeAttributes::set_mtime`] it can take
    /// the time away.
    pub fn set_mtime_nsec(&mut self, nsec: Option<u64>) {
        self.mtime_nsec = nsec;
        self.stated.put(Features::MTIME, nsec.is_some());
    }

    /// `extendedAttributes`: the extended attributes of the `user`
    /// namespace, by their names without the `user.` in front, in the order
    /// of their names. None says nothing about them. Some lists them all,
    /// so where it lists none the file has none.
    pub fn user_xattrs(&self) -> Option<impl ExactSizeIterator<Item = (&str, &[u8])>> {
        let xattrs = self.user_xattrs.as_deref()?;
        Some(xattrs.iter().map(|(name, value)| (name.as_str(), value.as_slice())))
    }

    /// The value of the extended attribute of the `user` namespace whose
    /// name without the `user.` in front is `name`, if the attributes list
    /// it.
    pub fn user_xattr_value(&self, name: &str) -> Option<&[u8]> {
        self.user_xattrs.as_deref()?.get(name).map(Vec::as_slice)
    }

    /// The extended attributes of the `user` namespace as the map that
    /// holds them, by their names.
    pub(crate) fn user_xattr_map(&self) -> Option<&BTreeMap<String, Vec<u8>>> {
        self.user_xattrs.as_deref()
    }

    /// Sets `extendedAttributes`, see [`InodeAttributes::user_xattrs`].
    pub fn set_user_xattrs(&mut self, xattrs: Option<BTreeMap<String, Vec<u8>>>) {
        self.filled_in.remove(Field::ExtendedAttributes);
        self.user_xattrs = xattrs.map(Box::new);
        self.stated.put(Features::USER_XATTR, self.user_xattrs.is_some());
    }

    /// Sets the extended attribute of the `user` namespace whose name
    /// without the `user.` in front is `name` to `value`, and returns the
    /// value it had, like [`BTreeMap::insert`]. Attributes that said
    /// nothing about the extended attributes list this one alone then.
    pub fn add_user_xattr(&mut self, name: impl Into<String>, value: impl Into<Vec<u8>>) -> Option<Vec<u8>> {
        self.filled_in.remove(Field::ExtendedAttributes);
        self.stated.put(Features::USER_XATTR, true);
        self.user_xattrs
            .get_or_insert_with(Box::default)
            .insert(name.into(), value.into())
    }

    /// Removes the extended attribute of the `user` namespace whose name
    /// without the `user.` in front is `name`, and returns its value, like
    /// [`BTreeMap::remove`].
    pub fn remove_user_xattr(&mut self, name: &str) -> Option<Vec<u8>> {
        self.filled_in.remove(Field::ExtendedAttributes);
        self.stated.put(Features::USER_XATTR, self.user_xattrs.is_some());
        self.user_xattrs.as_deref_mut()?.remove(name)
    }

    /// `readOnly`: whether the file is read-only, see
    /// [`InodeAttributes::is_dos_read_only`]. It stands for the read-only
    /// attribute of DOS and for [`GptPartition::FLAG_READ_ONLY`] too.
    pub fn read_only(&self) -> Option<bool> {
        self.read_only
    }

    /// Sets `readOnly`.
    pub fn set_read_only(&mut self, read_only: Option<bool>) {
        self.filled_in.remove(Field::ReadOnly);
        self.read_only = read_only;
        self.stated.put(Features::READ_ONLY, read_only.is_some());
    }

    /// `readOnly`, the inode flags and `extendedAttributes`, where a reader
    /// filled them in, see [`FilledIn`].
    pub fn filled_in(&self) -> FilledIn {
        self.filled_in.union(self.flags.filled_in())
    }

    /// Whether `other` has the same values: what the getters return. Unlike
    /// `==` it leaves out which values a reader filled in, see
    /// [`FilledIn`].
    pub fn eq_ignore_filled_in(&self, other: &InodeAttributes) -> bool {
        // Every field is named, so that a new field breaks the build here
        // until it is compared.
        let InodeAttributes {
            mode,
            uid,
            gid,
            user_name,
            group_name,
            mtime_nsec,
            user_xattrs,
            read_only,
            flags,
            filled_in: _,
            stated: _,
        } = self;
        *mode == other.mode
            && *uid == other.uid
            && *gid == other.gid
            && *user_name == other.user_name
            && *group_name == other.group_name
            && *mtime_nsec == other.mtime_nsec
            && *user_xattrs == other.user_xattrs
            && *read_only == other.read_only
            && flags.eq_ignore_filled_in(&other.flags)
    }

    /// The modification time, if the attributes have one.
    pub fn mtime(&self) -> Option<SystemTime> {
        self.mtime_nsec.map(|nsec| UNIX_EPOCH + Duration::from_nanos(nsec))
    }

    /// Sets the modification time to `time`. `mTimeNSec` counts
    /// nanoseconds since the epoch in 64 bits, which ends in the year
    /// 2554, and no manifest has the last of them, which the C API takes
    /// for no time. A time it cannot express leaves the attributes without
    /// one.
    pub fn set_mtime(&mut self, time: SystemTime) {
        let since = time.duration_since(UNIX_EPOCH).ok();
        let nsec = since.and_then(|since| u64::try_from(since.as_nanos()).ok());
        self.set_mtime_nsec(nsec.filter(|&nsec| nsec != u64::MAX));
    }

    /// Whether the file gets the read-only attribute in a file system with
    /// DOS attributes, such as FAT: what `readOnly` says, or else whether
    /// `mode` gives nobody write permission. Attributes with neither are
    /// not read-only.
    ///
    /// The specification lets `mode` stand in for `readOnly` for the DOS
    /// attribute only, and only where the manifest does not list the
    /// `read-only` feature. Where it lists it, an object without `readOnly`
    /// is not read-only, and a reader fills that in. The read-only flag of
    /// a GPT partition, [`GptPartition::FLAG_READ_ONLY`], is `readOnly`
    /// alone.
    pub fn is_dos_read_only(&self) -> bool {
        match (self.read_only, self.mode) {
            (Some(read_only), _) => read_only,
            (None, Some(mode)) => !mode.is_writable(),
            (None, None) => false,
        }
    }

    /// `flagAppendOnly`: whether the inode flag `FS_APPEND_FL` is set. None
    /// says nothing about it.
    pub fn flag_append_only(&self) -> Option<bool> {
        self.flags.get(InodeFlags::APPEND_ONLY)
    }

    /// Sets `flagAppendOnly`: the inode flag `FS_APPEND_FL` is set, cleared, or
    /// not known.
    /// `Some(false)` needs a manifest that records `flag-append-only` just as
    /// `Some(true)` does: a writer leaves a cleared flag out, and only the
    /// feature makes a missing field mean cleared.
    pub fn set_flag_append_only(&mut self, append_only: Option<bool>) {
        self.put_flag(InodeFlags::APPEND_ONLY, append_only);
    }

    /// `flagImmutable`: whether the inode flag `FS_IMMUTABLE_FL` is set. None
    /// says nothing about it.
    pub fn flag_immutable(&self) -> Option<bool> {
        self.flags.get(InodeFlags::IMMUTABLE)
    }

    /// Sets `flagImmutable`: the inode flag `FS_IMMUTABLE_FL` is set, cleared,
    /// or not known.
    /// `Some(false)` needs a manifest that records `flag-immutable` just as
    /// `Some(true)` does: a writer leaves a cleared flag out, and only the
    /// feature makes a missing field mean cleared.
    pub fn set_flag_immutable(&mut self, immutable: Option<bool>) {
        self.put_flag(InodeFlags::IMMUTABLE, immutable);
    }

    /// `flagNoAtime`: whether the inode flag `FS_NOATIME_FL` is set. None says
    /// nothing about it.
    pub fn flag_no_atime(&self) -> Option<bool> {
        self.flags.get(InodeFlags::NO_ATIME)
    }

    /// Sets `flagNoAtime`: the inode flag `FS_NOATIME_FL` is set, cleared, or
    /// not known.
    /// `Some(false)` needs a manifest that records `flag-no-atime` just as
    /// `Some(true)` does: a writer leaves a cleared flag out, and only the
    /// feature makes a missing field mean cleared.
    pub fn set_flag_no_atime(&mut self, no_atime: Option<bool>) {
        self.put_flag(InodeFlags::NO_ATIME, no_atime);
    }

    /// `flagNoCow`: whether the inode flag `FS_NOCOW_FL` is set. None says
    /// nothing about it.
    pub fn flag_no_cow(&self) -> Option<bool> {
        self.flags.get(InodeFlags::NO_COW)
    }

    /// Sets `flagNoCow`: the inode flag `FS_NOCOW_FL` is set, cleared, or not
    /// known.
    /// `Some(false)` needs a manifest that records `flag-no-cow` just as
    /// `Some(true)` does: a writer leaves a cleared flag out, and only the
    /// feature makes a missing field mean cleared.
    pub fn set_flag_no_cow(&mut self, no_cow: Option<bool>) {
        self.put_flag(InodeFlags::NO_COW, no_cow);
    }

    /// `flagNoDump`: whether the inode flag `FS_NODUMP_FL` is set. None says
    /// nothing about it.
    pub fn flag_no_dump(&self) -> Option<bool> {
        self.flags.get(InodeFlags::NO_DUMP)
    }

    /// Sets `flagNoDump`: the inode flag `FS_NODUMP_FL` is set, cleared, or not
    /// known.
    /// `Some(false)` needs a manifest that records `flag-no-dump` just as
    /// `Some(true)` does: a writer leaves a cleared flag out, and only the
    /// feature makes a missing field mean cleared.
    pub fn set_flag_no_dump(&mut self, no_dump: Option<bool>) {
        self.put_flag(InodeFlags::NO_DUMP, no_dump);
    }
}

/// A file object: what a manifest says about one file below its root.
///
/// Every field but the name and the type is optional. What the file is as
/// an inode, its access mode, owner, time and the like, is in
/// [`FileObject::inode()`], as it is for the root directory in the
/// [`RootObject`]. A reader fills in what follows from the other fields:
/// the size 0 for the hash of no data and that hash for the size 0, and
/// the size and the hash of a file whose contents object gives them. It
/// notes them, see [`FileObject::filled_in()`], and a writer leaves them
/// out.
///
/// The DOS attributes hidden, system and archive have a field each:
/// `flagHidden`, `flagSystem` and `flagArchive`. They are the attributes
/// of FAT, of exFAT and of file systems like them. The read-only attribute
/// has no field of its own. `readOnly` stands for it, see
/// [`InodeAttributes::read_only()`]. Only regular files and directories
/// have DOS attributes, and the root directory has none: the root
/// directory of FAT has no directory entry to keep them in.
///
/// `==` compares which values a reader filled in as well, see
/// [`FilledIn`]. [`FileObject::eq_ignore_filled_in`] compares the values
/// alone. Neither compares the windows of the directories the object is in,
/// which a reader notes, see [`FileObject::check_validity`]: they are what
/// the manifest says of other objects. Both compare the values of extension
/// fields by the equivalence of the specification, see [`ExtensionValue`].
/// The fields this crate knows compare by what they hold instead: a hash
/// written in either case is one hash, and so is a literal or the value of
/// an extended attribute in either alphabet of Base64, which the
/// specification calls two values.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct FileObject {
    name: NameBuf,
    inode_type: InodeType,
    size: Option<u64>,
    sha256: Option<Sha256>,
    contents: ContentsList,
    inode_token: Option<NonZeroU64>,
    major: Option<u64>,
    minor: Option<u64>,
    gpt: Option<Box<GptPartition>>,
    /// `flagHidden`, `flagSystem` and `flagArchive`: the DOS attributes the
    /// object states.
    dos_flags: FlagStates<DosFlags>,
    inode: InodeAttributes,
    validity_window: ValidityWindow,
    /// The window the object inherits from the directories it is in and
    /// from the root, which a reader notes.
    inherited_window: InheritedWindow,
    /// The size and the hash, where a reader filled them in. `dos_flags`
    /// notes the DOS attributes a reader filled in.
    filled_in: FilledIn,
    /// The features of the fields the object has itself. Its inode
    /// attributes keep theirs, and a partition is asked for those of its
    /// fields, see [`GptPartition::stated_features`]. The fields are
    /// private to this module, so that nothing changes one without what
    /// keeps its feature in step.
    stated: StatedFeatures,
    extensions: Extensions,
}

impl PartialEq for FileObject {
    fn eq(&self, other: &FileObject) -> bool {
        // Every field is named, so that a new field breaks the build here
        // until it is compared. A partition without fields is none, as
        // FileObject::gpt() has it.
        let FileObject {
            name,
            inode_type,
            size,
            sha256,
            contents,
            inode_token,
            major,
            minor,
            gpt: _,
            dos_flags,
            inode,
            validity_window,
            inherited_window: _,
            filled_in,
            stated,
            extensions,
        } = self;
        *name == other.name
            && *inode_type == other.inode_type
            && *size == other.size
            && *sha256 == other.sha256
            && *contents == other.contents
            && *inode_token == other.inode_token
            && *major == other.major
            && *minor == other.minor
            && self.gpt() == other.gpt()
            && *dos_flags == other.dos_flags
            && *inode == other.inode
            && *validity_window == other.validity_window
            && *filled_in == other.filled_in
            && *stated == other.stated
            && *extensions == other.extensions
    }
}

impl Eq for FileObject {}

/// The contents objects of a file object, and what the last fill-in found
/// of them, which the next one goes on from, see
/// [`FileObject::fill_in_from_contents`]. An add keeps that, and any other
/// change of them forgets it. They compare and show as the contents
/// objects alone.
#[derive(Clone, Default)]
struct ContentsList {
    objects: Vec<ContentsObject>,
    checked: ContentsChecked,
}

impl From<Vec<ContentsObject>> for ContentsList {
    fn from(objects: Vec<ContentsObject>) -> ContentsList {
        ContentsList {
            objects,
            checked: ContentsChecked::default(),
        }
    }
}

impl Deref for ContentsList {
    type Target = [ContentsObject];

    fn deref(&self) -> &[ContentsObject] {
        &self.objects
    }
}

impl PartialEq for ContentsList {
    fn eq(&self, other: &ContentsList) -> bool {
        self.objects == other.objects
    }
}

impl Eq for ContentsList {}

impl fmt::Debug for ContentsList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.objects, f)
    }
}

impl FileObject {
    /// The fields of a file object that belong to a feature, each with its
    /// feature, in the order of their names. Those of the DOS attributes
    /// are in [`DosFlags::FIELDS`], those of the inode attributes in
    /// [`InodeAttributes::FEATURE_FIELDS`].
    const FEATURE_FIELDS: [(Field, Features); 12] = [
        (Field::Contents, Features::SYMLINK),
        (Field::GptFlagGrowFileSystem, Features::GPT_FLAG_GROW_FILE_SYSTEM),
        (Field::GptFlagNoAuto, Features::GPT_FLAG_NO_AUTO),
        (Field::GptFlags, Features::GPT_FLAGS),
        (Field::GptLabel, Features::GPT_LABEL),
        (Field::GptTypeUuid, Features::GPT_TYPE_UUID),
        (Field::GptUuid, Features::GPT_UUID),
        (Field::InodeToken, Features::HARDLINK),
        (Field::Major, Features::DEVICE),
        (Field::Minor, Features::DEVICE),
        (Field::Sha256, Features::SHA256),
        (Field::Size, Features::SIZE),
    ];

    /// A file object for the regular file `name` that says nothing else
    /// about it.
    pub fn new(name: NameBuf) -> FileObject {
        FileObject {
            name,
            inode_type: InodeType::Regular,
            size: None,
            sha256: None,
            contents: ContentsList::default(),
            inode_token: None,
            major: None,
            minor: None,
            gpt: None,
            dos_flags: FlagStates::default(),
            inode: InodeAttributes::default(),
            validity_window: ValidityWindow::default(),
            inherited_window: InheritedWindow::default(),
            filled_in: FilledIn::default(),
            stated: StatedFeatures::default(),
            extensions: Extensions::default(),
        }
    }

    /// `name`: the path of the file below the root.
    pub fn name(&self) -> &Name {
        &self.name
    }

    /// Sets `name`. An object that leaves the directory it is in for
    /// another one leaves what it inherited from the directories it was in
    /// behind, which a reader noted, see [`FileObject::check_validity`].
    pub fn set_name(&mut self, name: NameBuf) {
        if name.parent() != self.name.parent() {
            self.inherited_window = InheritedWindow::default();
        }
        self.name = name;
    }

    /// The name, the object taken apart for it.
    pub fn into_name(self) -> NameBuf {
        self.name
    }

    /// `type`: the inode type. An object that does not say is a regular
    /// file.
    pub fn inode_type(&self) -> InodeType {
        self.inode_type
    }

    /// Sets `type`, and fills in again what follows from the size, the hash
    /// and the contents objects, as [`FileObject::set_contents`] does: only
    /// an object of a type that has data has any of them, see
    /// [`InodeType::has_data`]. What a reader filled in is dropped first.
    pub fn set_inode_type(&mut self, inode_type: InodeType) {
        self.drop_filled_in();
        self.put_inode_type(inode_type);
        self.fill_in_from_contents();
    }

    /// Sets `type`, but drops and fills in nothing. A reader does so with
    /// the type in a record, which it checks and fills in with the rest of
    /// the object.
    pub(crate) fn put_inode_type(&mut self, inode_type: InodeType) {
        self.inode_type = inode_type;
        self.state_target();
    }

    /// `size`: the size of the data in bytes. For a symbolic link that is
    /// the length of its target, for a directory the size of the manifest
    /// of its own that `contents` refers to. A manifest has any but
    /// `u64::MAX`.
    pub fn size(&self) -> Option<u64> {
        self.size
    }

    /// Sets `size`, and fills in again what follows from it, from the hash
    /// and from the contents objects, as [`FileObject::set_contents`] does:
    /// what a reader filled in is dropped first. None takes away the size
    /// the object states, and one that follows from the contents objects is
    /// filled in again then.
    pub fn set_size(&mut self, size: Option<u64>) {
        self.put_size(size);
        self.fill_in_from_contents();
    }

    /// Sets `size` and drops what a reader filled in, but fills in nothing
    /// again. A reader does so with the size in a record, which it checks
    /// and fills in with the rest of the object.
    pub(crate) fn put_size(&mut self, size: Option<u64>) {
        self.drop_filled_in();
        self.size = size;
        self.stated.put(Features::SIZE, size.is_some());
    }

    /// `sha256`: the hash of the data.
    pub fn sha256(&self) -> Option<Sha256> {
        self.sha256
    }

    /// Sets `sha256`, and fills in again what follows from it, from the
    /// size and from the contents objects, as [`FileObject::set_contents`]
    /// does: what a reader filled in is dropped first. None takes away the
    /// hash the object states, and one that follows from the contents
    /// objects is filled in again then.
    pub fn set_sha256(&mut self, sha256: Option<Sha256>) {
        self.put_sha256(sha256);
        self.fill_in_from_contents();
    }

    /// Sets `sha256` and drops what a reader filled in, but fills in
    /// nothing again. A reader does so with the hash in a record, which it
    /// checks and fills in with the rest of the object.
    pub(crate) fn put_sha256(&mut self, sha256: Option<Sha256>) {
        self.drop_filled_in();
        self.sha256 = sha256;
        self.stated.put(Features::SHA256, sha256.is_some());
    }

    /// `contents`: where the data can be taken from. A regular file without
    /// contents objects has its data in the file of its own name next to
    /// the manifest, see [`FileObject::sources`].
    pub fn contents(&self) -> &[ContentsObject] {
        &self.contents
    }

    /// Sets `contents`, and fills in what follows from them as a reader
    /// does, see [`FilledIn`]: what each contents object says of its own
    /// data, and the size and the hash of the data of the file. Only a
    /// contents object a reader takes gives anything. Where one has a value
    /// a reader refuses, such as a URL that is no absolute URI, or fields
    /// that contradict each other, nothing is filled in for it, and
    /// the size and the hash of the file are not filled in either. What a
    /// reader filled in that no longer follows is dropped, and what the
    /// object states stays. A writer refuses an object whose fields
    /// contradict each other or that has such a value, and more than
    /// [`MAX_CONTENTS`] contents objects, for which nothing is filled in at
    /// all.
    ///
    /// [`MAX_CONTENTS`]: crate::MAX_CONTENTS
    pub fn set_contents(&mut self, contents: Vec<ContentsObject>) {
        self.drop_filled_in();
        self.put_contents(contents);
        self.fill_in_from_contents();
    }

    /// Adds the contents object `contents` after those the object has, and
    /// fills in what follows from them as [`FileObject::set_contents`]
    /// does.
    pub fn add_contents_object(&mut self, contents: ContentsObject) {
        self.drop_filled_in();
        self.contents.objects.push(contents);
        self.state_target();
        self.fill_in_from_contents();
    }

    /// Sets `contents` as they are: nothing is filled in from them, and
    /// what a reader filled in stays. A reader does so with the contents
    /// objects of a record, which it checks and fills in with the rest of
    /// the object, a walk with the target of a symbolic link, and the
    /// manifest builder with those of an object it kept.
    pub(crate) fn put_contents(&mut self, contents: Vec<ContentsObject>) {
        self.contents = ContentsList::from(contents);
        self.state_target();
    }

    /// The contents objects, to change what each of them says. How many
    /// they are stays, which the feature `symlink` of a symbolic link
    /// follows from. What a fill-in found of them is forgotten.
    #[cfg(test)]
    pub(crate) fn contents_mut(&mut self) -> &mut [ContentsObject] {
        self.contents.checked = ContentsChecked::default();
        &mut self.contents.objects
    }

    /// The contents object with the number `index`, if there is one, to
    /// give it what nothing follows from, such as its extension fields.
    pub(crate) fn contents_object_mut(&mut self, index: usize) -> Option<&mut ContentsObject> {
        self.contents.objects.get_mut(index)
    }

    /// What the last fill-in from the contents objects found of them, see
    /// [`FileObject::fill_in_from_contents`].
    pub(crate) fn contents_checked(&self) -> ContentsChecked {
        self.contents.checked
    }

    /// The contents objects, to fill in what follows from them, and what
    /// the last fill-in found of them, to note what this one finds.
    pub(crate) fn contents_checked_mut(&mut self) -> (&mut [ContentsObject], &mut ContentsChecked) {
        (&mut self.contents.objects, &mut self.contents.checked)
    }

    /// Takes `contents` out of the object, with the size and the hash a
    /// reader filled in, which follow from them. Set back with
    /// [`FileObject::set_contents`], they fill them in again.
    pub fn take_contents(&mut self) -> Vec<ContentsObject> {
        self.drop_filled_in();
        self.stated.put(Features::SYMLINK, false);
        std::mem::take(&mut self.contents).objects
    }

    /// The target of a symbolic link: the literal the manifest carries for
    /// it, whole and as it is stored, the first there is. None for an
    /// object that is no symbolic link, and for one whose target the
    /// manifest doesn't carry that way: in an encoding, as a part of a
    /// literal or in a file. A literal of another size than the object
    /// gives is no target either.
    pub fn symlink_target(&self) -> Option<&[u8]> {
        if self.inode_type != InodeType::Symlink {
            return None;
        }
        self.contents.iter().find_map(|contents| {
            let literal = contents.literal()?;
            let whole = contents.encoding.is_none()
                && contents.offset == 0
                && self.size.is_none_or(|size| size == literal.len() as u64);
            whole.then_some(literal)
        })
    }

    /// Sets the target of a symbolic link to `target`, which need not be
    /// UTF-8. The object gets one contents object with the target as its
    /// literal, in place of those it had, and fills in what follows from
    /// it as [`FileObject::set_contents`] does. None takes the target away
    /// with all contents objects. An object that is no symbolic link takes
    /// no target, fails with [`ErrorKind::InvalidArgument`], and stays as it
    /// is: the data that the manifest carries for a regular file is a
    /// contents object like any other, see
    /// [`FileObject::add_contents_object`].
    pub fn set_symlink_target(&mut self, target: Option<Vec<u8>>) -> Result<(), Error> {
        if self.inode_type != InodeType::Symlink {
            let message = format!(
                "'{}': only a symbolic link has a target, and this is a {}",
                self.name.as_str().escape_debug(),
                self.inode_type
            );
            return Err(Error::new(ErrorKind::InvalidArgument, message).named(self.name.as_str()));
        }
        let literal = target.map(|target| ContentsObject::new(ContentsLocation::Literal(target)));
        self.set_contents(literal.into_iter().collect());
        Ok(())
    }

    /// States the feature `symlink` where the object is a symbolic link
    /// with contents objects, which are its target then, and takes it back
    /// where it is not.
    fn state_target(&mut self) {
        self.stated
            .put(Features::SYMLINK, self.has_feature_field(Field::Contents));
    }

    /// Fills in the size and the hash of the data, `data` from
    /// [`FileObject::check_consistency`], where the object does not give
    /// them, and notes them as filled in. What the object gives stays as
    /// it is, and what is filled in states no feature.
    pub(crate) fn fill_in_data(&mut self, data: SizeAndHash) {
        if self.size.is_none() && data.size.is_some() {
            self.size = data.size;
            self.filled_in.insert(Field::Size);
        }
        if self.sha256.is_none() && data.sha256.is_some() {
            self.sha256 = data.sha256;
            self.filled_in.insert(Field::Sha256);
        }
    }

    /// `inodeToken`: the objects that carry the same token are hard links
    /// to one file. None is a file of its own. A [`Reader`](crate::Reader)
    /// doesn't compare the objects that share a token, see there.
    pub fn inode_token(&self) -> Option<NonZeroU64> {
        self.inode_token
    }

    /// Sets `inodeToken`.
    pub fn set_inode_token(&mut self, token: Option<NonZeroU64>) {
        self.inode_token = token;
        self.stated.put(Features::HARDLINK, token.is_some());
    }

    /// `major`: the major number of a device node. A manifest has any but
    /// `u64::MAX`.
    pub fn major(&self) -> Option<u64> {
        self.major
    }

    /// Sets `major`.
    pub fn set_major(&mut self, major: Option<u64>) {
        self.major = major;
        self.state_device();
    }

    /// `minor`: the minor number of a device node. A manifest has any but
    /// `u64::MAX`.
    pub fn minor(&self) -> Option<u64> {
        self.minor
    }

    /// Sets `minor`.
    pub fn set_minor(&mut self, minor: Option<u64>) {
        self.minor = minor;
        self.state_device();
    }

    /// States the feature `device` where the object has one of the device
    /// numbers, and takes it back where it has neither.
    fn state_device(&mut self) {
        self.stated
            .put(Features::DEVICE, self.major.is_some() || self.minor.is_some());
    }

    /// The `gpt` fields, if the object describes a partition. A partition
    /// without any of them is none, also one whose fields were taken away
    /// in place, see [`FileObject::gpt_mut`].
    pub fn gpt(&self) -> Option<&GptPartition> {
        self.gpt.as_deref().filter(|gpt| !gpt.is_empty())
    }

    /// The `gpt` fields to change in place, if the object describes a
    /// partition. Nothing is filled in again when they change: a `gptFlags`
    /// that a reader filled in stays as it is, see [`GptPartition`]. Once
    /// all of them are taken away, the object describes no partition, as
    /// with [`FileObject::set_gpt`].
    pub fn gpt_mut(&mut self) -> Option<&mut GptPartition> {
        self.gpt.as_deref_mut().filter(|gpt| !gpt.is_empty())
    }

    /// The `gpt` fields to change in place, made first where the object
    /// has none.
    pub(crate) fn gpt_or_insert_default(&mut self) -> &mut GptPartition {
        self.gpt.get_or_insert_with(Box::default)
    }

    /// Sets the `gpt` fields. A partition without any of them is none, as
    /// None is: the object describes no partition then.
    pub fn set_gpt(&mut self, gpt: Option<GptPartition>) {
        self.gpt = gpt.filter(|gpt| !gpt.is_empty()).map(Box::new);
    }

    /// Takes the `gpt` fields out of the object.
    pub fn take_gpt(&mut self) -> Option<GptPartition> {
        self.gpt.take().map(|gpt| *gpt).filter(|gpt| !gpt.is_empty())
    }

    /// The inode attributes of the file.
    pub fn inode(&self) -> &InodeAttributes {
        &self.inode
    }

    /// The inode attributes of the file, to change them.
    pub fn inode_mut(&mut self) -> &mut InodeAttributes {
        &mut self.inode
    }

    /// The extension fields: the fields a vendor adds, named in the style of
    /// `x<Vendor>Foobar`, with their values, in the order of their names, see
    /// [`ExtensionName`]. An object has the extension fields it has, maybe
    /// none. No feature records them, so every object can have them, and
    /// [`FileObject::retain_features`] keeps them.
    pub fn extensions(&self) -> impl ExactSizeIterator<Item = (&ExtensionName, &ExtensionValue)> {
        self.extensions.iter()
    }

    /// The value of the extension field `name`, if the object has one. A
    /// name that is no extension name has none.
    pub fn extension_value(&self, name: &str) -> Option<&ExtensionValue> {
        self.extensions.get(name)
    }

    /// Sets the extension fields to `extensions`, in place of those the
    /// object has. An empty map takes them all away.
    pub fn set_extensions(&mut self, extensions: BTreeMap<ExtensionName, ExtensionValue>) {
        self.extensions.set(extensions);
    }

    /// Adds the extension field `name` with the value `value`, or gives the
    /// field of that name that value where the object has it, and returns
    /// the value it had, like [`BTreeMap::insert`].
    pub fn add_extension(&mut self, name: ExtensionName, value: ExtensionValue) -> Option<ExtensionValue> {
        self.extensions.add(name, value)
    }

    /// The extension fields, taken out of the object, as a reader moves
    /// them to the root file object.
    pub(crate) fn take_extensions(&mut self) -> Extensions {
        std::mem::take(&mut self.extensions)
    }

    /// The extension fields as the object keeps them.
    pub(crate) fn extension_fields(&self) -> &Extensions {
        &self.extensions
    }

    /// Sets the extension fields to `extensions`, as
    /// [`FileObject::set_extensions`] does.
    pub(crate) fn put_extensions(&mut self, extensions: Extensions) {
        self.extensions = extensions;
    }

    /// `validSinceUSec`, `validUntilUSec` and `validity`: when the file may
    /// be used.
    pub fn validity_window(&self) -> ValidityWindow {
        self.validity_window
    }

    /// Sets `validSinceUSec`, `validUntilUSec` and `validity`.
    pub fn set_validity_window(&mut self, validity_window: ValidityWindow) {
        self.validity_window = validity_window;
    }

    /// `validSinceUSec`, `validUntilUSec` and `validity`, to change them in
    /// place.
    pub(crate) fn validity_window_mut(&mut self) -> &mut ValidityWindow {
        &mut self.validity_window
    }

    /// Notes the window the object inherits from the directories it is in
    /// and from the root, as a reader does.
    pub(crate) fn set_inherited_window(&mut self, window: InheritedWindow) {
        self.inherited_window = window;
    }

    /// The size and the hash, where a reader filled them in: the marks the
    /// object keeps itself, without those of its DOS attributes, which
    /// [`FileObject::dos_flags`] has, and of its inode attributes.
    pub(crate) fn own_filled_in(&self) -> FilledIn {
        self.filled_in
    }

    /// Notes the size and the hash as filled in by a reader where `marks`
    /// has them, and as given where it does not.
    pub(crate) fn set_own_filled_in(&mut self, marks: FilledIn) {
        self.filled_in = marks;
        self.stated.put(Features::SIZE, self.has_feature_field(Field::Size));
        self.stated.put(Features::SHA256, self.has_feature_field(Field::Sha256));
    }

    /// What a reader filled in of the object: its size, its hash, its DOS
    /// attributes and the flags of its partition, and what
    /// [`InodeAttributes::filled_in()`] says of its inode attributes, see
    /// [`FilledIn`]. A writer leaves these out.
    pub fn filled_in(&self) -> FilledIn {
        let gpt = self.gpt.as_deref().map(|gpt| gpt.filled_in);
        self.filled_in
            .union(self.dos_flags.filled_in())
            .union(gpt.unwrap_or_default())
            .union(self.inode.filled_in())
    }

    /// Whether `other` has the same values: what the getters return, those
    /// of the contents objects and of the inode attributes among them.
    /// Unlike `==` it leaves out which values a reader filled in, see
    /// [`FilledIn`].
    ///
    /// ```
    /// use uapi16::{FileObject, NameBuf, Object, Reader, Sha256};
    ///
    /// let manifest = concat!(
    ///     "\x1e{\"mediaType\":\"application/vnd.uapi.16.manifest\"}\n",
    ///     "\x1e{\"name\":\"e\",\"size\":0}\n",
    ///     "\x1e{\"mediaType\":\"application/vnd.uapi.16.trailer\"}\n",
    /// );
    /// let mut reader = Reader::open(manifest.as_bytes());
    /// // The root file object comes first.
    /// let Some(Object::Root(_)) = reader.next().transpose()? else {
    ///     panic!("no root file object");
    /// };
    /// let Some(Object::File(read)) = reader.next().transpose()? else {
    ///     panic!("no file object");
    /// };
    /// // The reader filled in the hash of no data for the size 0.
    /// let read = read.unverified();
    /// let mut set = FileObject::new(NameBuf::new("e")?);
    /// set.set_size(Some(0));
    /// set.set_sha256(Some(Sha256::EMPTY));
    /// assert!(read.eq_ignore_filled_in(&set));
    /// assert_ne!(**read, set);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn eq_ignore_filled_in(&self, other: &FileObject) -> bool {
        // Every field is named, so that a new field breaks the build here
        // until it is compared.
        let FileObject {
            name,
            inode_type,
            size,
            sha256,
            contents,
            inode_token,
            major,
            minor,
            gpt: _,
            dos_flags,
            inode,
            validity_window,
            inherited_window: _,
            filled_in: _,
            stated: _,
            extensions,
        } = self;
        *name == other.name
            && *inode_type == other.inode_type
            && *size == other.size
            && *sha256 == other.sha256
            && contents.len() == other.contents.len()
            && contents
                .iter()
                .zip(other.contents.iter())
                .all(|(contents, other)| contents.eq_ignore_filled_in(other))
            && *inode_token == other.inode_token
            && *major == other.major
            && *minor == other.minor
            && match (self.gpt(), other.gpt()) {
                (Some(gpt), Some(other)) => gpt.eq_ignore_filled_in(other),
                (gpt, other) => gpt.is_none() && other.is_none(),
            }
            && dos_flags.eq_ignore_filled_in(&other.dos_flags)
            && inode.eq_ignore_filled_in(&other.inode)
            && *validity_window == other.validity_window
            && *extensions == other.extensions
    }

    /// Drops the size and the hash a reader filled in, which follow from
    /// each other and from the contents objects: they are None, and
    /// neither is noted as filled in.
    fn drop_filled_in(&mut self) {
        let filled_in = std::mem::take(&mut self.filled_in);
        if filled_in.contains(Field::Size) {
            self.size = None;
        }
        if filled_in.contains(Field::Sha256) {
            self.sha256 = None;
        }
    }

    /// Whether the object has `field`, one of [`FileObject::FEATURE_FIELDS`],
    /// other than one a reader filled in. `contents` belongs to a feature on
    /// a symbolic link only.
    fn has_feature_field(&self, field: Field) -> bool {
        match field {
            Field::Contents => self.inode_type == InodeType::Symlink && !self.contents.is_empty(),
            Field::InodeToken => self.inode_token.is_some(),
            Field::Major => self.major.is_some(),
            Field::Minor => self.minor.is_some(),
            Field::Sha256 => self.sha256.is_some() && !self.filled_in.contains(field),
            Field::Size => self.size.is_some() && !self.filled_in.contains(field),
            // The other fields are those of a partition.
            _ => self.gpt.as_deref().is_some_and(|gpt| gpt.has_feature_field(field)),
        }
    }

    /// Takes away `field`, one of [`FileObject::FEATURE_FIELDS`], as its
    /// setter does with None, also where a reader filled it in. Taking
    /// away the size, the hash or the contents objects drops the size and
    /// the hash a reader filled in, which follow from them. So each of the
    /// three is taken only where the object has it, and what a reader
    /// filled in stays where there is nothing to take.
    fn take_feature_field(&mut self, field: Field) {
        match field {
            // The contents objects belong to a feature on a symbolic link
            // only.
            Field::Contents => {
                if self.has_feature_field(field) {
                    self.take_contents();
                }
            }
            Field::InodeToken => self.set_inode_token(None),
            Field::Major => self.set_major(None),
            Field::Minor => self.set_minor(None),
            // A size or a hash that follows from other fields goes with its
            // feature too, so it is not filled in again.
            Field::Sha256 => {
                if self.sha256.is_some() {
                    self.put_sha256(None);
                }
            }
            Field::Size => {
                if self.size.is_some() {
                    self.put_size(None);
                }
            }
            // The other fields are those of a partition, which goes with
            // the last of its fields: a reader has none for a file without
            // any of them.
            _ => {
                if let Some(gpt) = self.gpt.as_deref_mut().filter(|gpt| !gpt.is_empty()) {
                    gpt.take_feature_field(field);
                    if gpt.is_empty() {
                        self.gpt = None;
                    }
                }
            }
        }
    }

    /// The fields the object has that belong to a feature, each with its
    /// feature: the fields a manifest that does not record the feature
    /// cannot have. Its own come first, then those of its inode
    /// attributes. Its own include the fields `vacant` that its record
    /// states and that it does not keep.
    pub(crate) fn feature_fields(&self, vacant: Vacant) -> impl Iterator<Item = (Field, Features)> + '_ {
        let inode_type = self.inode_type;
        FileObject::FEATURE_FIELDS
            .into_iter()
            .filter(move |(field, _)| self.has_feature_field(*field) || vacant.has_feature_field(*field, inode_type))
            .chain(self.dos_flags.feature_fields())
            .chain(self.inode.feature_fields())
    }

    /// The features whose fields the object has, see [`Features`]. A
    /// manifest records them all or the object is not one of its file
    /// objects. What a reader filled in, see [`FilledIn`], does not count.
    pub fn stated_features(&self) -> Features {
        let stated = self.stated.0 | self.inode.stated.0;
        match self.gpt.as_deref() {
            Some(gpt) => stated | gpt.stated_features(),
            None => stated,
        }
    }

    /// Takes away the fields of every feature that is not in `features`,
    /// those of the inode attributes among them. So a caller sets all it
    /// knows of a file and keeps what its manifest records. The name, the
    /// type and the fields that belong to no feature stay, the extension
    /// fields among them. An object whose data starts at an offset in a file
    /// reaches to the end of it once its size goes, and a hash that stays no
    /// longer fits. A `gptFlags` that a reader filled in on a regular file
    /// takes the flags that `readOnly`, `gptFlagNoAuto` and
    /// `gptFlagGrowFileSystem` give as they are before any of them goes. It
    /// is stated from then on where one of them that goes is true, so that
    /// the partition keeps that flag.
    pub fn retain_features(&mut self, features: Features) {
        // The flags of the fields a gptFlags that a reader filled in
        // follows from, before they go.
        let flags = self.default_gpt_flags();
        for (field, feature) in FileObject::FEATURE_FIELDS {
            if !features.contains(feature) {
                self.take_feature_field(field);
            }
        }
        self.dos_flags.retain(DosFlags::recorded_by(features));
        self.stated.put_flags(&self.dos_flags);
        self.inode.retain_features(features);
        // That gptFlags keeps them, and is stated from then on where the
        // fields that are left no longer give them.
        let left = self.default_gpt_flags();
        let Some(gpt) = self.gpt.as_deref_mut() else {
            return;
        };
        if self.inode_type == InodeType::Regular && gpt.filled_in.contains(Field::GptFlags) {
            gpt.flags = Some(flags);
            if flags != left {
                gpt.filled_in.remove(Field::GptFlags);
            }
        }
    }

    /// Fills in what `features`, which its manifest records, say about the
    /// fields the object does not have: a flag the manifest records is
    /// cleared, the file is not read-only if the manifest records
    /// `readOnly`, it has no extended attributes if the manifest records
    /// them, and a regular file has the two flags of its partition cleared,
    /// and `gptFlags` with only those flags set whose fields are true,
    /// where the manifest records them, see [`GptPartition`]. What is
    /// filled in states no feature.
    pub(crate) fn fill_in(&mut self, features: Features) {
        self.dos_flags.fill_in(features, self.inode_type);
        self.inode.fill_in(features, self.inode_type);
        let flags = Features::GPT_FLAGS | Features::GPT_FLAG_NO_AUTO | Features::GPT_FLAG_GROW_FILE_SYSTEM;
        if self.inode_type == InodeType::Regular && features & flags != Features::NONE {
            let default_flags = self.default_gpt_flags();
            self.gpt_or_insert_default().fill_in(features, default_flags);
        }
    }

    /// The `gptFlags` of the object where its manifest lists `gpt-flags`
    /// and its record has none: the flags of `gptFlagNoAuto`, `readOnly`
    /// and `gptFlagGrowFileSystem` set where those are true, and no other
    /// flag. A reader fills them in, and a writer leaves out a `gptFlags`
    /// that is just them, see [`GptPartition`].
    pub(crate) fn default_gpt_flags(&self) -> u64 {
        let gpt = self.gpt();
        [
            (gpt.and_then(GptPartition::flag_no_auto), GptPartition::FLAG_NO_AUTO),
            (self.inode.read_only(), GptPartition::FLAG_READ_ONLY),
            (
                gpt.and_then(GptPartition::flag_grow_file_system),
                GptPartition::FLAG_GROW_FILE_SYSTEM,
            ),
        ]
        .into_iter()
        .filter(|&(field, _)| field == Some(true))
        .fold(0, |flags, (_, flag)| flags | flag)
    }

    /// What the object says about the DOS attributes: which of them it
    /// states, which of those are set and which a reader filled in.
    pub(crate) fn dos_flags(&self) -> FlagStates<DosFlags> {
        self.dos_flags
    }

    /// Sets what the object says about the DOS attributes.
    pub(crate) fn set_dos_flags(&mut self, states: FlagStates<DosFlags>) {
        self.dos_flags = states;
        self.stated.put_flags(&self.dos_flags);
    }

    /// States the DOS attribute `flag` as set or cleared, or as not known,
    /// see [`FlagStates::put`].
    pub(crate) fn put_dos_flag(&mut self, flag: DosFlags, state: Option<bool>) {
        self.dos_flags.put(flag, state);
        self.stated.put_flags(&self.dos_flags);
    }

    /// The field of the first flag the object states that it cannot have:
    /// only regular files and directories have flags.
    pub(crate) fn unpermitted_flag(&self) -> Option<Field> {
        self.dos_flags
            .unpermitted_field(self.inode_type)
            .or_else(|| self.inode.flags.unpermitted_field(self.inode_type))
    }

    /// Checks that the object may be used at the time `now_usec`, in
    /// microseconds since the epoch: that it is not revoked, that the time
    /// is inside its validity window, and that it is inside the windows of
    /// the directories it is in and of the root, none of which is revoked,
    /// which it inherits, see [`ValidityWindow`]. A revocation counts before
    /// any window. The error names the directory that is revoked or whose
    /// window the time is not in, or says the manifest for the root. A
    /// reader notes those windows in each object it hands out, and a copy
    /// keeps them. An object made by hand inherits nothing, and neither does
    /// one that [`FileObject::set_name`] moves to another directory.
    ///
    /// In a manifest that is not complete and declares no order, an object
    /// below a directory that the manifest lists, but not among the objects
    /// that follow it right away, inherits neither the window nor the
    /// revocation of that directory, see [`Reader`](crate::Reader). A
    /// consumer that relies on the windows or the revocation of directories
    /// requires the code point order in such a manifest.
    pub fn check_validity(&self, now_usec: u64) -> Result<(), Error> {
        let name = self.name.as_str();
        let (own, inherited) = (&self.validity_window, self.inherited_window);
        let checked = if own.validity != Validity::Revoked && inherited.is_revoked() {
            inherited.check(now_usec, name)
        } else {
            own.check(now_usec, format_args!("'{}'", name.escape_debug()))
                .and_then(|()| inherited.check(now_usec, name))
        };
        checked.map_err(|e| e.named(name))
    }

    /// `flagArchive`: whether the DOS attribute `ATTR_ARCHIVE` is set. None
    /// says nothing about it.
    pub fn flag_archive(&self) -> Option<bool> {
        self.dos_flags.get(DosFlags::ARCHIVE)
    }

    /// Sets `flagArchive`: the DOS attribute `ATTR_ARCHIVE` is set, cleared, or
    /// not known.
    /// `Some(false)` needs a manifest that records `flag-archive` just as
    /// `Some(true)` does: a writer leaves a cleared flag out, and only the
    /// feature makes a missing field mean cleared.
    pub fn set_flag_archive(&mut self, archive: Option<bool>) {
        self.put_dos_flag(DosFlags::ARCHIVE, archive);
    }

    /// `flagHidden`: whether the DOS attribute `ATTR_HIDDEN` is set. None says
    /// nothing about it.
    pub fn flag_hidden(&self) -> Option<bool> {
        self.dos_flags.get(DosFlags::HIDDEN)
    }

    /// Sets `flagHidden`: the DOS attribute `ATTR_HIDDEN` is set, cleared, or
    /// not known.
    /// `Some(false)` needs a manifest that records `flag-hidden` just as
    /// `Some(true)` does: a writer leaves a cleared flag out, and only the
    /// feature makes a missing field mean cleared.
    pub fn set_flag_hidden(&mut self, hidden: Option<bool>) {
        self.put_dos_flag(DosFlags::HIDDEN, hidden);
    }

    /// `flagSystem`: whether the DOS attribute `ATTR_SYSTEM` is set. None says
    /// nothing about it.
    pub fn flag_system(&self) -> Option<bool> {
        self.dos_flags.get(DosFlags::SYSTEM)
    }

    /// Sets `flagSystem`: the DOS attribute `ATTR_SYSTEM` is set, cleared, or
    /// not known.
    /// `Some(false)` needs a manifest that records `flag-system` just as
    /// `Some(true)` does: a writer leaves a cleared flag out, and only the
    /// feature makes a missing field mean cleared.
    pub fn set_flag_system(&mut self, system: Option<bool>) {
        self.put_dos_flag(DosFlags::SYSTEM, system);
    }
}

/// The root file object: what a manifest says about the root directory of
/// the tree it describes, and about the manifest itself.
///
/// It is the first object of a manifest. It has no name and is a
/// directory, so neither is a field here. Like a [`FileObject`] it has the
/// inode attributes of its directory and a validity window, which is that
/// of the whole manifest. The other fields only the root file object has:
/// what the manifest records, the order it lists its file objects in and
/// which files it lists, and the identity of the file system or of the
/// partition table the file objects are placed in. A new one,
/// [`RootObject::default`], declares the code point order.
///
/// `==` compares which values a reader filled in as well, see
/// [`FilledIn`]. [`RootObject::eq_ignore_filled_in`] compares the values
/// alone. Both compare the values of extension fields by the equivalence of
/// the specification, see [`ExtensionValue`]. The fields this crate knows
/// compare by what they hold instead: a UUID written in either case is one
/// UUID, and so is the value of an extended attribute in either alphabet of
/// Base64, which the specification calls two values.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RootObject {
    pub(crate) inode: InodeAttributes,
    pub(crate) file_system: FileSystemIdentity,
    pub(crate) gpt_disk_uuid: Option<Uuid>,
    pub(crate) order: Option<Order>,
    pub(crate) complete: Complete,
    pub(crate) features: Features,
    pub(crate) validity_window: ValidityWindow,
    pub(crate) extensions: Extensions,
}

impl Default for RootObject {
    /// The root file object of a new manifest, which says nothing but that
    /// it records the default features and lists its file objects in the
    /// code point order. A writer then refuses a name that comes after one
    /// it sorts before, and so one that comes twice. A caller that writes
    /// them in an order of its own takes the order away with
    /// [`RootObject::set_order`]. It declares the manifest complete, as a
    /// root file object without `complete` does.
    fn default() -> RootObject {
        RootObject {
            inode: InodeAttributes::default(),
            file_system: FileSystemIdentity::default(),
            gpt_disk_uuid: None,
            order: Some(Order::Codepoint),
            complete: Complete::Yes,
            features: Features::DEFAULT,
            validity_window: ValidityWindow::default(),
            extensions: Extensions::default(),
        }
    }
}

impl RootObject {
    /// The fields of the root file object that belong to a feature, each
    /// with its feature, in the order of their names. Those of the inode
    /// attributes are in [`InodeAttributes::FEATURE_FIELDS`].
    const FEATURE_FIELDS: [(Field, Features); 4] = [
        (Field::FatSerial, Features::FAT_SERIAL),
        (Field::FsLabel, Features::FS_LABEL),
        (Field::FsUuid, Features::FS_UUID),
        (Field::GptDiskUuid, Features::GPT_DISK_UUID),
    ];

    /// The inode attributes of the root directory.
    pub fn inode(&self) -> &InodeAttributes {
        &self.inode
    }

    /// The inode attributes of the root directory, to change them.
    pub fn inode_mut(&mut self) -> &mut InodeAttributes {
        &mut self.inode
    }

    /// `fsUUID`, `fsLabel` and `fatSerial`: the identity of the file
    /// system the file objects are placed in.
    pub fn file_system(&self) -> &FileSystemIdentity {
        &self.file_system
    }

    /// The identity of the file system, to change it.
    pub fn file_system_mut(&mut self) -> &mut FileSystemIdentity {
        &mut self.file_system
    }

    /// `gptDiskUuid`: the disk UUID of the GPT partition table the file
    /// objects are placed in as partitions.
    pub fn gpt_disk_uuid(&self) -> Option<Uuid> {
        self.gpt_disk_uuid
    }

    /// Sets `gptDiskUuid`.
    pub fn set_gpt_disk_uuid(&mut self, uuid: Option<Uuid>) {
        self.gpt_disk_uuid = uuid;
    }

    /// `order`: the order the manifest lists its file objects in. None for
    /// a manifest that declares none, whose file objects come in the order
    /// of its writer. A reader checks the file objects against the order
    /// the manifest declares, so a consumer that relies on an order checks
    /// here that the manifest declares it.
    pub fn order(&self) -> Option<Order> {
        self.order
    }

    /// Sets `order`. None takes it away, which a new root file object
    /// declares, see [`RootObject::default`].
    pub fn set_order(&mut self, order: Option<Order>) {
        self.order = order;
    }

    /// `complete`: which files of its tree the manifest lists,
    /// [`Complete::Yes`] for a root file object without the field. A reader
    /// checks the file objects against it, see [`Reader`](crate::Reader). A
    /// consumer that builds a file system from a manifest should refuse one
    /// that is not complete, as the specification recommends, rather than
    /// make up the directories that the manifest leaves out.
    pub fn complete(&self) -> Complete {
        self.complete
    }

    /// Sets `complete`. A writer leaves out the field where it is
    /// [`Complete::Yes`].
    pub fn set_complete(&mut self, complete: Complete) {
        self.complete = complete;
    }

    /// `features`: what the manifest records, [`Features::DEFAULT`] where
    /// the root file object lists none.
    pub fn features(&self) -> Features {
        self.features
    }

    /// Sets `features`.
    pub fn set_features(&mut self, features: Features) {
        self.features = features;
    }

    /// `validSinceUSec`, `validUntilUSec` and `validity`: when the
    /// manifest may be used.
    pub fn validity_window(&self) -> ValidityWindow {
        self.validity_window
    }

    /// Sets `validSinceUSec`, `validUntilUSec` and `validity`.
    pub fn set_validity_window(&mut self, validity_window: ValidityWindow) {
        self.validity_window = validity_window;
    }

    /// The extension fields: the fields a vendor adds, with their values,
    /// in the order of their names, see [`ExtensionName`]. The root has the
    /// extension fields it has, maybe none. No feature records them, and
    /// [`RootObject::retain_features`] keeps them.
    pub fn extensions(&self) -> impl ExactSizeIterator<Item = (&ExtensionName, &ExtensionValue)> {
        self.extensions.iter()
    }

    /// The value of the extension field `name`, if the root has one. A
    /// name that is no extension name has none.
    pub fn extension_value(&self, name: &str) -> Option<&ExtensionValue> {
        self.extensions.get(name)
    }

    /// Sets the extension fields to `extensions`, in place of those the
    /// root has. An empty map takes them all away.
    pub fn set_extensions(&mut self, extensions: BTreeMap<ExtensionName, ExtensionValue>) {
        self.extensions.set(extensions);
    }

    /// Adds the extension field `name` with the value `value`, or gives the
    /// field of that name that value where the root has it, and returns
    /// the value it had, like [`BTreeMap::insert`].
    pub fn add_extension(&mut self, name: ExtensionName, value: ExtensionValue) -> Option<ExtensionValue> {
        self.extensions.add(name, value)
    }

    /// Whether `other` has the same values: what the getters return, those
    /// of the inode attributes among them. Unlike `==` it leaves out which
    /// values a reader filled in, see [`FilledIn`].
    pub fn eq_ignore_filled_in(&self, other: &RootObject) -> bool {
        // Every field is named, so that a new field breaks the build here
        // until it is compared.
        let RootObject {
            inode,
            file_system,
            gpt_disk_uuid,
            order,
            complete,
            features,
            validity_window,
            extensions,
        } = self;
        inode.eq_ignore_filled_in(&other.inode)
            && file_system.eq_ignore_filled_in(&other.file_system)
            && *gpt_disk_uuid == other.gpt_disk_uuid
            && *order == other.order
            && *complete == other.complete
            && *features == other.features
            && *validity_window == other.validity_window
            && *extensions == other.extensions
    }

    /// What a reader filled in of the root: the label of its file system,
    /// and what [`InodeAttributes::filled_in()`] says of the inode
    /// attributes of the root directory, see [`FilledIn`]. A writer leaves
    /// these out.
    pub fn filled_in(&self) -> FilledIn {
        self.inode.filled_in().union(self.file_system.filled_in)
    }

    /// Whether the object has `field`, one of
    /// [`RootObject::FEATURE_FIELDS`], other than one a reader filled in.
    fn has_feature_field(&self, field: Field) -> bool {
        match field {
            Field::FatSerial => self.file_system.fat_serial.is_some(),
            Field::FsLabel => self.file_system.label.is_some() && !self.file_system.filled_in.contains(field),
            Field::FsUuid => self.file_system.uuid.is_some(),
            Field::GptDiskUuid => self.gpt_disk_uuid.is_some(),
            _ => false,
        }
    }

    /// The fields the object has that belong to a feature, each with its
    /// feature: the fields a manifest that does not record the feature
    /// cannot have. Its own come first, then those of its inode
    /// attributes.
    pub(crate) fn feature_fields(&self) -> impl Iterator<Item = (Field, Features)> + '_ {
        RootObject::FEATURE_FIELDS
            .into_iter()
            .filter(|(field, _)| self.has_feature_field(*field))
            .chain(self.inode.feature_fields())
    }

    /// The features whose fields the object has, see [`Features`]. A
    /// manifest records them all or this is not its root file object. What
    /// a reader filled in, see [`FilledIn`], does not count.
    pub fn stated_features(&self) -> Features {
        RootObject::FEATURE_FIELDS
            .into_iter()
            .filter(|(field, _)| self.has_feature_field(*field))
            .fold(self.inode.stated.0, |features, (_, feature)| features | feature)
    }

    /// Takes away `field`, one of [`RootObject::FEATURE_FIELDS`], as its
    /// setter does with None.
    fn take_feature_field(&mut self, field: Field) {
        match field {
            Field::FatSerial => self.file_system.set_fat_serial(None),
            Field::FsLabel => self.file_system.set_label(None),
            Field::FsUuid => self.file_system.set_uuid(None),
            Field::GptDiskUuid => self.set_gpt_disk_uuid(None),
            _ => {}
        }
    }

    /// Takes away the fields of every feature that is not in `features`,
    /// those of the inode attributes among them, as
    /// [`FileObject::retain_features`] does for a file object. So a caller
    /// sets all it knows of the root directory and its file system, and
    /// keeps what its manifest records, as [`Writer::begin`] and
    /// [`ManifestWriter::add_root`] refuse a root with a field of a feature
    /// the manifest does not record. The features, the order and the
    /// `complete` the root declares stay, and so do its window and its
    /// extension fields.
    ///
    /// ```
    /// use uapi16::{RootObject, Writer};
    ///
    /// let mut root = RootObject::default();
    /// root.file_system_mut().set_label(Some("ESP".to_owned()));
    /// // The default features have no label of a file system.
    /// assert!(Writer::open(Vec::new()).begin(&root).is_err());
    /// root.retain_features(root.features());
    /// assert!(Writer::open(Vec::new()).begin(&root).is_ok());
    /// ```
    ///
    /// [`Writer::begin`]: crate::Writer::begin
    /// [`ManifestWriter::add_root`]: crate::ManifestWriter::add_root
    pub fn retain_features(&mut self, features: Features) {
        for (field, feature) in RootObject::FEATURE_FIELDS {
            if !features.contains(feature) {
                self.take_feature_field(field);
            }
        }
        self.inode.retain_features(features);
    }

    /// Fills in what `features`, which the manifest records, say about the
    /// fields of the root directory the object does not have, as
    /// [`FileObject::fill_in`] does for a file object, and the empty label
    /// of a file system that has none where the manifest records
    /// `fs-label`.
    pub(crate) fn fill_in(&mut self, features: Features) {
        self.inode.fill_in(features, InodeType::Directory);
        if features.contains(Features::FS_LABEL) && self.file_system.label.is_none() {
            self.file_system.label = Some(String::new());
            self.file_system.filled_in.insert(Field::FsLabel);
        }
    }

    /// Checks that the manifest may be used at the time `now_usec`, in
    /// microseconds since the epoch: that its root file object is not
    /// revoked and that the time is inside its validity window. The error
    /// is about the root, whose name is the empty one.
    pub fn check_validity(&self, now_usec: u64) -> Result<(), Error> {
        let checked = self.validity_window.check(now_usec, "the manifest");
        checked.map_err(|e| e.named(Name::ROOT.as_str()))
    }
}

/// A signature object: a signature over the manifest up to the first
/// signature object.
///
/// A manifest can carry several. This crate reads them and does not
/// verify them.
///
/// No signature covers a signature object: anyone can add, change or
/// remove its mechanism, its key and its extension fields without breaking
/// a signature. So a caller must not let them change what a verified
/// manifest means. The mechanism and the key only help to pick the verifier
/// and the key for a signature. Metadata that a signature is to vouch for,
/// such as what a manifest is for, goes into the root object, which is
/// signed, see [`RootObject::set_extensions`].
///
/// A key that signs manifests should not also sign data or digests that
/// others choose, as a service that signs submitted build artifacts does.
/// A signature does not say what it was made for, so whoever gets the key
/// to sign the bytes of a manifest, or their digest, has a valid signature
/// of that manifest.
///
/// `==` and Hash compare the values of extension fields by the equivalence
/// of the specification, see [`ExtensionValue`]. The fields this crate knows
/// compare by what they hold instead: a key written in either case is one
/// key, and so is data in either alphabet of Base64, which the
/// specification calls two values.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct SignatureObject {
    pub(crate) mechanism: String,
    pub(crate) key: Option<Vec<u8>>,
    pub(crate) data: Option<Vec<u8>>,
    pub(crate) extensions: Extensions,
}

impl SignatureObject {
    /// A signature object of the mechanism `mechanism`, without a key
    /// and without data.
    pub fn new(mechanism: impl Into<String>) -> SignatureObject {
        SignatureObject {
            mechanism: mechanism.into(),
            key: None,
            data: None,
            extensions: Extensions::default(),
        }
    }

    /// `mechanism`: how the signature was made. The specification has
    /// `openpgp` and `pkcs7`.
    pub fn mechanism(&self) -> &str {
        &self.mechanism
    }

    /// Sets `mechanism`.
    pub fn set_mechanism(&mut self, mechanism: impl Into<String>) {
        self.mechanism = mechanism.into();
    }

    /// `key`: what identifies the key, such as its fingerprint.
    pub fn key(&self) -> Option<&[u8]> {
        self.key.as_deref()
    }

    /// Sets `key`.
    pub fn set_key(&mut self, key: Option<Vec<u8>>) {
        self.key = key;
    }

    /// `data`: the signature. For `openpgp` it is an OpenPGP signature of a
    /// binary document, signature type 0x00, without ASCII armor. For
    /// `pkcs7` it is a signature in DER.
    pub fn data(&self) -> Option<&[u8]> {
        self.data.as_deref()
    }

    /// Sets `data`.
    pub fn set_data(&mut self, data: Option<Vec<u8>>) {
        self.data = data;
    }

    /// The extension fields: the fields a vendor adds, with their values,
    /// in the order of their names, see [`ExtensionName`]. A signature
    /// object has the extension fields it has, maybe none. No signature
    /// covers them: anyone can add, change or remove them without breaking
    /// one, see [`SignatureObject`].
    pub fn extensions(&self) -> impl ExactSizeIterator<Item = (&ExtensionName, &ExtensionValue)> {
        self.extensions.iter()
    }

    /// The value of the extension field `name`, if the object has one. A
    /// name that is no extension name has none. No signature covers it, see
    /// [`SignatureObject`].
    pub fn extension_value(&self, name: &str) -> Option<&ExtensionValue> {
        self.extensions.get(name)
    }

    /// Sets the extension fields to `extensions`, in place of those the
    /// object has. An empty map takes them all away.
    pub fn set_extensions(&mut self, extensions: BTreeMap<ExtensionName, ExtensionValue>) {
        self.extensions.set(extensions);
    }

    /// Adds the extension field `name` with the value `value`, or gives the
    /// field of that name that value where the object has it, and returns
    /// the value it had, like [`BTreeMap::insert`].
    pub fn add_extension(&mut self, name: ExtensionName, value: ExtensionValue) -> Option<ExtensionValue> {
        self.extensions.add(name, value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ManifestProblem;
    use std::collections::HashSet;

    /// Gives an object a field.
    type Give<T> = fn(&mut T);

    /// The features `object` states, gathered from its fields with the
    /// tables. What the object keeps is held against them.
    fn stated_by_the_fields(object: &FileObject) -> Features {
        object
            .feature_fields(Vacant::NONE)
            .fold(Features::NONE, |features, (_, feature)| features | feature)
    }

    #[test]
    fn inode_types() {
        for (name, inode_type) in [
            ("reg", InodeType::Regular),
            ("dir", InodeType::Directory),
            ("lnk", InodeType::Symlink),
            ("fifo", InodeType::Fifo),
            ("chr", InodeType::CharDevice),
            ("blk", InodeType::BlockDevice),
            ("sock", InodeType::Socket),
        ] {
            assert_eq!(name.parse(), Ok(inode_type));
            assert_eq!(inode_type.as_str(), name);
            assert_eq!(inode_type.to_string(), name);
            assert_eq!(inode_type.has_data(), ["reg", "dir", "lnk"].contains(&name), "{}", name);
            assert_eq!(inode_type.is_device(), ["chr", "blk"].contains(&name), "{}", name);
        }
        for name in ["", "REG", "file", "symlink", "reg "] {
            let e = name.parse::<InodeType>().unwrap_err();
            assert_eq!(e.text(), Some(name));
            assert_eq!(e.to_string(), format!("'{}' is not an inode type", name));
        }
    }

    /// The types of file a test makes without help, and a device node every
    /// system has. FileObject::from_metadata() is tested with a FIFO as well.
    #[test]
    fn inode_types_of_files() {
        use crate::testing::TempDir;
        use std::os::unix::fs::symlink;
        use std::os::unix::net::UnixListener;

        let tmp = TempDir::new("inode-types");
        let dir = &tmp.0;
        fs::write(dir.join("file"), b"").unwrap();
        fs::create_dir(dir.join("dir")).unwrap();
        symlink("file", dir.join("link")).unwrap();
        let _socket = UnixListener::bind(dir.join("socket")).unwrap();
        for (path, inode_type) in [
            (dir.join("file"), InodeType::Regular),
            (dir.join("dir"), InodeType::Directory),
            (dir.join("link"), InodeType::Symlink),
            (dir.join("socket"), InodeType::Socket),
            ("/dev/null".into(), InodeType::CharDevice),
        ] {
            let file_type = fs::symlink_metadata(&path).unwrap().file_type();
            assert_eq!(InodeType::try_from(file_type), Ok(inode_type), "{}", path.display());
        }
    }

    #[test]
    fn modes() {
        for bits in [0, 0o644, 0o755, 0o4755, 0o7777] {
            let mode = Mode::new(bits).unwrap();
            assert_eq!(mode.bits(), bits);
            assert_eq!(u32::from(mode), bits);
        }
        let refused = InvalidValue::new("the bits of a mode");
        assert_eq!(refused.to_string(), "not the bits of a mode");
        for bits in [0o10000, 0o100644, u32::MAX] {
            assert_eq!(Mode::new(bits), Err(refused.clone()), "{:o}", bits);
        }
        for (bits, writable) in [
            (0o644, true),
            (0o444, false),
            (0o020, true),
            (0o002, true),
            (0o555, false),
            (0o7555, false),
            (0, false),
        ] {
            assert_eq!(Mode::new(bits).unwrap().is_writable(), writable, "{:o}", bits);
        }
        assert_eq!(format!("{:?}", Mode::new(0o644).unwrap()), "Mode(0o644)");
    }

    /// The type and the mode of an `st_mode`, as the C API takes them: the
    /// bits of the file type say the type, and a mode leaves them out, all
    /// of them, and refuses any other bit that is none of a mode.
    #[test]
    fn st_modes() {
        for (bits, inode_type) in [
            (libc::S_IFREG, InodeType::Regular),
            (libc::S_IFDIR, InodeType::Directory),
            (libc::S_IFLNK, InodeType::Symlink),
            (libc::S_IFIFO, InodeType::Fifo),
            (libc::S_IFCHR, InodeType::CharDevice),
            (libc::S_IFBLK, InodeType::BlockDevice),
            (libc::S_IFSOCK, InodeType::Socket),
        ] {
            assert_eq!(InodeType::from_st_mode(bits), Ok(inode_type));
            assert_eq!(InodeType::from_st_mode(bits | 0o7777), Ok(inode_type));
            assert_eq!(Mode::from_st_mode(bits | 0o644), Mode::new(0o644));
        }
        let no_type = InvalidValue::new("the bits of a file type");
        for bits in [
            0, 0o644, 0o030000, 0o050000, 0o070000, 0o110000, 0o130000, 0o150000, 0o160000,
        ] {
            assert_eq!(InodeType::from_st_mode(bits), Err(no_type.clone()), "{:o}", bits);
        }
        assert_eq!(InodeType::from_st_mode(libc::S_IFMT), Err(no_type));
        assert_eq!(Mode::from_st_mode(libc::S_IFMT | 0o7777), Mode::new(0o7777));
        assert_eq!(Mode::from_st_mode(0o4755), Mode::new(0o4755));
        let refused = InvalidValue::new("the bits of a mode");
        for bits in [0o200000, 0o200644, libc::S_IFREG | 0o200000, u32::MAX] {
            assert_eq!(Mode::from_st_mode(bits), Err(refused.clone()), "{:o}", bits);
        }
        assert_eq!(Mode::from_bits_truncate(u32::MAX), Mode::new(0o7777).unwrap());
    }

    #[test]
    fn uuids() {
        let bytes = [
            0x4f, 0x68, 0xbc, 0xe3, 0xe8, 0xcd, 0x4d, 0xb1, 0x96, 0xe7, 0xfb, 0xca, 0xf9, 0x84, 0xb7, 0x09,
        ];
        // The groups of the text form are the whole UUID.
        assert_eq!(Uuid::GROUPS.iter().sum::<usize>(), Uuid::SIZE);
        let uuid = Uuid::new(bytes);
        let text = "4f68bce3-e8cd-4db1-96e7-fbcaf984b709";
        assert_eq!(uuid.to_string(), text);
        assert_eq!(format!("{:?}", uuid), format!("Uuid({})", text));
        assert_eq!(uuid.as_bytes(), &bytes);
        for spelling in [
            text.to_string(),
            text.to_uppercase(),
            text.replace('-', ""),
            format!("urn:uuid:{}", text),
            format!("URN:UUID:{}", text.to_uppercase()),
            format!("urn:uuid:{}", text.replace('-', "")),
        ] {
            assert_eq!(spelling.parse(), Ok(uuid), "{}", spelling);
        }
        for bad in [
            "",
            "not-a-uuid",
            "4f68bce3-e8cd-4db1-96e7-fbcaf984b70",
            "4f68bce3-e8cd-4db1-96e7-fbcaf984b7090",
            "4f68bce3e8cd-4db1-96e7-fbcaf984b709",
            "4f68bce3-e8cd-4db1-96e7fbcaf984b709-",
            "4f68bce3-e8cd-4db1-96e7-fbcaf984b70g",
            "4f68bce3 e8cd 4db1 96e7 fbcaf984b709",
            "4f68bce3e8cd4db196e7fbcaf984b70 9",
            "{4f68bce3-e8cd-4db1-96e7-fbcaf984b709}",
            "urn:uuid:",
            "uuid:4f68bce3-e8cd-4db1-96e7-fbcaf984b709",
            // Whitespace, a sign or a prefix where a digit belongs, at the
            // length of a UUID.
            "4f68bce3e8cd4db196e7fbcaf984b7 9",
            " f68bce3e8cd4db196e7fbcaf984b709",
            "4f68bce3-e8cd-4db1-96e7-fbcaf984b70\n",
            "4f68bce3-e8cd-4db1-96e7-\tbcaf984b709",
            "+f68bce3-e8cd-4db1-96e7-fbcaf984b709",
            "0x68bce3e8cd4db196e7fbcaf984b709",
            // Characters of more than one byte, where a cut by bytes
            // would fall inside one.
            "12345678\u{e9}",
            "\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}",
            "4f68bce3-e8cd-4db1-96e7-fbcaf984b7\u{e9}",
        ] {
            assert_eq!(bad.parse::<Uuid>().unwrap_err().text(), Some(bad), "{:?}", bad);
        }
    }

    #[test]
    fn fat_serials() {
        assert_eq!(format!("{:?}", FatSerial::new(0x1234_abcd)), "FatSerial(0x1234abcd)");
    }

    #[test]
    fn times() {
        let mut inode = InodeAttributes::default();
        assert_eq!(inode.mtime(), None);
        inode.set_mtime(UNIX_EPOCH);
        assert_eq!((inode.mtime_nsec, inode.mtime()), (Some(0), Some(UNIX_EPOCH)));
        let time = UNIX_EPOCH + Duration::new(1_700_000_000, 5);
        inode.set_mtime(time);
        assert_eq!(inode.mtime_nsec, Some(1_700_000_000_000_000_005));
        assert_eq!(inode.mtime(), Some(time));
        // mTimeNSec holds nanoseconds since the epoch in 64 bits: up to the
        // year 2554 but for the last of them, which C takes for none, and
        // nothing before 1970.
        let last = UNIX_EPOCH + Duration::from_nanos(u64::MAX - 1);
        inode.set_mtime(last);
        assert_eq!((inode.mtime_nsec, inode.mtime()), (Some(u64::MAX - 1), Some(last)));
        inode.set_mtime(last + Duration::from_nanos(1));
        assert_eq!(inode.mtime_nsec, None);
        inode.set_mtime(last + Duration::from_nanos(2));
        assert_eq!(inode.mtime_nsec, None);
        inode.set_mtime(UNIX_EPOCH - Duration::from_secs(1));
        assert_eq!(inode.mtime_nsec, None);
    }

    #[test]
    fn read_only() {
        let mut inode = InodeAttributes::default();
        assert!(!inode.is_dos_read_only());
        inode.set_mode(Some(Mode::new(0o444).unwrap()));
        assert!(inode.is_dos_read_only());
        inode.set_mode(Some(Mode::new(0o464).unwrap()));
        assert!(!inode.is_dos_read_only());
        inode.set_read_only(Some(true));
        assert!(inode.is_dos_read_only());
        inode.set_mode(None);
        assert!(inode.is_dos_read_only());
        inode.set_read_only(Some(false));
        assert!(!inode.is_dos_read_only());
        // What readOnly says counts, the false a reader fills in too.
        inode.set_mode(Some(Mode::new(0o444).unwrap()));
        assert!(!inode.is_dos_read_only());
    }

    #[test]
    fn validity() {
        assert_eq!(
            (Validity::Good.as_str(), Validity::Revoked.as_str()),
            ("good", "revoked")
        );
        assert_eq!(Validity::Revoked.to_string(), "revoked");
        assert_eq!(ValidityWindow::default().validity, Validity::Good);
        let kind = |object: &FileObject, now| object.check_validity(now).map_err(|e| e.kind());
        let mut object = FileObject::new(NameBuf::new("d/x").unwrap());
        assert_eq!(kind(&object, 0), Ok(()));
        assert_eq!(kind(&object, u64::MAX), Ok(()));
        object.validity_window.valid_since_usec = 10;
        object.validity_window.valid_until_usec = Some(20);
        assert_eq!(kind(&object, 9), Err(ErrorKind::NotYetValid));
        assert_eq!(kind(&object, 10), Ok(()));
        assert_eq!(kind(&object, 19), Ok(()));
        assert_eq!(kind(&object, 20), Err(ErrorKind::Expired));
        let e = object.check_validity(20).unwrap_err();
        assert_eq!((e.name(), e.to_string().as_str()), (Some("d/x"), "'d/x' has expired"));
        assert_eq!(
            object.check_validity(9).unwrap_err().to_string(),
            "'d/x' is not valid yet"
        );
        // Revoked whatever the time is.
        object.validity_window.validity = Validity::Revoked;
        for now in [9, 15, 20] {
            assert_eq!(kind(&object, now), Err(ErrorKind::Revoked));
        }
        assert_eq!(object.check_validity(15).unwrap_err().to_string(), "'d/x' is revoked");
        // The root file object speaks for the manifest. Its name is the
        // empty one.
        let mut root = RootObject::default();
        assert_eq!(root.check_validity(u64::MAX).map_err(|e| e.kind()), Ok(()));
        root.validity_window.valid_until_usec = Some(1);
        let e = root.check_validity(1).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Expired);
        assert_eq!(
            (e.name(), e.to_string().as_str()),
            (Some(""), "the manifest has expired")
        );
        root.validity_window.validity = Validity::Revoked;
        assert_eq!(
            root.check_validity(0).unwrap_err().to_string(),
            "the manifest is revoked"
        );
    }

    #[test]
    fn flags() {
        // The tables are in the order of the names of the fields, and each
        // has every flag of its kind.
        let dos: Vec<&str> = DosFlags::FIELDS.iter().map(|(_, field, _)| field.as_str()).collect();
        let inode: Vec<&str> = InodeFlags::FIELDS.iter().map(|(_, field, _)| field.as_str()).collect();
        assert!(dos.windows(2).all(|pair| pair[0] < pair[1]), "{:?}", dos);
        assert!(inode.windows(2).all(|pair| pair[0] < pair[1]), "{:?}", inode);
        let every_dos = DosFlags::FIELDS
            .iter()
            .fold(DosFlags::default(), |every, (flag, _, _)| every | *flag);
        let every_inode = InodeFlags::FIELDS
            .iter()
            .fold(InodeFlags::default(), |every, (flag, _, _)| every | *flag);
        assert_eq!((every_dos, every_inode), (DosFlags::ALL, InodeFlags::ALL));
        // A field is the field of one kind of flags.
        assert!(dos.iter().all(|field| !inode.contains(field)));
        for &(flag, _, _) in DosFlags::FIELDS {
            assert_eq!((!flag & flag, !flag | flag), (DosFlags::default(), DosFlags::ALL));
        }
        for &(flag, _, _) in InodeFlags::FIELDS {
            assert_eq!((!flag & flag, !flag | flag), (InodeFlags::default(), InodeFlags::ALL));
        }
        assert_eq!(
            (!DosFlags::default(), !InodeFlags::ALL),
            (DosFlags::ALL, InodeFlags::default())
        );
        let flags = DosFlags::HIDDEN | DosFlags::ARCHIVE;
        assert!(flags.contains(DosFlags::ARCHIVE) && !flags.contains(DosFlags::ALL));
        assert_eq!(flags.without(DosFlags::ARCHIVE), DosFlags::HIDDEN);
        assert_eq!(format!("{:?}", flags), "DosFlags(flagArchive | flagHidden)");
        assert_eq!(
            format!("{:?}", InodeFlags::NO_COW | InodeFlags::APPEND_ONLY),
            "InodeFlags(flagAppendOnly | flagNoCow)"
        );
        assert_eq!(format!("{:?}", InodeFlags::default()), "InodeFlags()");
        // What an object says about the flags of one kind.
        let mut states = FlagStates::default();
        assert_eq!(states.get(InodeFlags::IMMUTABLE), None);
        states.put(InodeFlags::IMMUTABLE, Some(true));
        states.put(InodeFlags::NO_DUMP, Some(false));
        assert_eq!(states.get(InodeFlags::IMMUTABLE), Some(true));
        assert_eq!(states.get(InodeFlags::NO_DUMP), Some(false));
        assert_eq!(states.get(InodeFlags::NO_COW), None);
        assert_eq!(states.stated, InodeFlags::IMMUTABLE | InodeFlags::NO_DUMP);
        assert_eq!(states.set, InodeFlags::IMMUTABLE);
        states.put(InodeFlags::IMMUTABLE, Some(false));
        assert_eq!(states.get(InodeFlags::IMMUTABLE), Some(false));
        states.put(InodeFlags::IMMUTABLE, None);
        states.put(InodeFlags::NO_DUMP, None);
        assert_eq!(states, FlagStates::default());
    }

    /// Every flag has a getter and a setter of its own, for its field and
    /// no other.
    #[test]
    fn flag_accessors() {
        type Get<T> = fn(&T) -> Option<bool>;
        type Set<T> = fn(&mut T, Option<bool>);
        let inode: [(InodeFlags, Get<InodeAttributes>, Set<InodeAttributes>); 5] = [
            (
                InodeFlags::APPEND_ONLY,
                InodeAttributes::flag_append_only,
                InodeAttributes::set_flag_append_only,
            ),
            (
                InodeFlags::IMMUTABLE,
                InodeAttributes::flag_immutable,
                InodeAttributes::set_flag_immutable,
            ),
            (
                InodeFlags::NO_ATIME,
                InodeAttributes::flag_no_atime,
                InodeAttributes::set_flag_no_atime,
            ),
            (
                InodeFlags::NO_COW,
                InodeAttributes::flag_no_cow,
                InodeAttributes::set_flag_no_cow,
            ),
            (
                InodeFlags::NO_DUMP,
                InodeAttributes::flag_no_dump,
                InodeAttributes::set_flag_no_dump,
            ),
        ];
        let dos: [(DosFlags, Get<FileObject>, Set<FileObject>); 3] = [
            (
                DosFlags::ARCHIVE,
                FileObject::flag_archive,
                FileObject::set_flag_archive,
            ),
            (DosFlags::HIDDEN, FileObject::flag_hidden, FileObject::set_flag_hidden),
            (DosFlags::SYSTEM, FileObject::flag_system, FileObject::set_flag_system),
        ];
        // One pair for every field, in the order of the fields.
        let fields: Vec<InodeFlags> = InodeFlags::FIELDS.iter().map(|&(flag, _, _)| flag).collect();
        assert_eq!(inode.map(|(flag, _, _)| flag).to_vec(), fields);
        let fields: Vec<DosFlags> = DosFlags::FIELDS.iter().map(|&(flag, _, _)| flag).collect();
        assert_eq!(dos.map(|(flag, _, _)| flag).to_vec(), fields);
        for state in [Some(true), Some(false), None] {
            for (flag, get, set) in inode {
                let mut attributes = InodeAttributes::default();
                set(&mut attributes, state);
                assert_eq!(get(&attributes), state, "{:?}", flag);
                let stated = if state.is_some() { flag } else { InodeFlags::default() };
                assert_eq!(attributes.flags.stated, stated, "{:?}", flag);
                assert_eq!(attributes.flags.get(flag), state, "{:?}", flag);
            }
            for (flag, get, set) in dos {
                let mut object = FileObject::new(NameBuf::new("f").unwrap());
                set(&mut object, state);
                assert_eq!(get(&object), state, "{:?}", flag);
                let stated = if state.is_some() { flag } else { DosFlags::default() };
                assert_eq!(object.dos_flags.stated, stated, "{:?}", flag);
                assert_eq!(object.dos_flags.get(flag), state, "{:?}", flag);
            }
        }
    }

    #[test]
    fn features_of_the_fields() {
        const UUID: Uuid = Uuid::new([1; Uuid::SIZE]);
        // Every feature has a field, of a file object or of the root file
        // object, and every table is in the order of the names.
        let tables: [&[(Field, Features)]; 3] = [
            &InodeAttributes::FEATURE_FIELDS,
            &FileObject::FEATURE_FIELDS,
            &RootObject::FEATURE_FIELDS,
        ];
        for table in tables {
            assert!(
                table.windows(2).all(|pair| pair[0].0.as_str() < pair[1].0.as_str()),
                "{:?}",
                table
            );
        }
        let dos = DosFlags::FIELDS.iter().map(|&(_, field, feature)| (field, feature));
        let inode = InodeFlags::FIELDS.iter().map(|&(_, field, feature)| (field, feature));
        let every = tables
            .iter()
            .flat_map(|table| table.iter().copied())
            .chain(dos)
            .chain(inode)
            .fold(Features::NONE, |every, (_, feature)| every | feature);
        assert_eq!(every, Features::ALL);
        // A field makes a file object state its feature.
        assert_eq!(
            FileObject::new(NameBuf::new("f").unwrap()).stated_features(),
            Features::NONE
        );
        let partition = |set: Give<GptPartition>| {
            let mut gpt = GptPartition::default();
            set(&mut gpt);
            Some(gpt)
        };
        let cases: [(Give<FileObject>, Features); 14] = [
            (|o| o.set_size(Some(1)), Features::SIZE),
            (|o| o.set_sha256(Some(Sha256::EMPTY)), Features::SHA256),
            (|o| o.set_inode_token(NonZeroU64::new(1)), Features::HARDLINK),
            (|o| o.set_major(Some(1)), Features::DEVICE),
            (|o| o.set_minor(Some(1)), Features::DEVICE),
            (|o| o.set_flag_hidden(Some(false)), Features::FLAG_HIDDEN),
            (|o| o.set_flag_system(Some(true)), Features::FLAG_SYSTEM),
            (|o| o.set_flag_archive(Some(true)), Features::FLAG_ARCHIVE),
            (|o| o.inode.set_mode(Mode::new(0o644).ok()), Features::MODE),
            (|o| o.inode.set_uid(Some(0)), Features::UID),
            (|o| o.inode.set_user_name(Some("u".into())), Features::USER_NAME),
            (|o| o.inode.set_mtime_nsec(Some(0)), Features::MTIME),
            (|o| o.inode.set_user_xattrs(Some(BTreeMap::new())), Features::USER_XATTR),
            (|o| o.inode.set_read_only(Some(false)), Features::READ_ONLY),
        ];
        for (set, feature) in cases {
            let mut object = FileObject::new(NameBuf::new("f").unwrap());
            set(&mut object);
            assert_eq!(object.stated_features(), feature, "{:?}", object);
        }
        let partitions: [(Give<GptPartition>, Features); 6] = [
            (|gpt| gpt.label = Some("l".into()), Features::GPT_LABEL),
            (|gpt| gpt.uuid = Some(UUID), Features::GPT_UUID),
            (|gpt| gpt.type_uuid = Some(UUID), Features::GPT_TYPE_UUID),
            (|gpt| gpt.flags = Some(0), Features::GPT_FLAGS),
            (|gpt| gpt.flag_no_auto = Some(false), Features::GPT_FLAG_NO_AUTO),
            (
                |gpt| gpt.flag_grow_file_system = Some(true),
                Features::GPT_FLAG_GROW_FILE_SYSTEM,
            ),
        ];
        for (set, feature) in partitions {
            let mut object = FileObject::new(NameBuf::new("f").unwrap());
            object.set_gpt(partition(set));
            assert_eq!(object.stated_features(), feature, "{:?}", object);
        }
        let mut object = FileObject::new(NameBuf::new("f").unwrap());
        object.inode.set_gid(Some(0));
        object.inode.set_group_name(Some("g".into()));
        assert_eq!(object.stated_features(), Features::GID | Features::GROUP_NAME);
        for &(flag, _, feature) in InodeFlags::FIELDS {
            let mut object = FileObject::new(NameBuf::new("f").unwrap());
            object.inode.put_flag(flag, Some(true));
            assert_eq!(object.stated_features(), feature, "{:?}", flag);
        }
        // The contents of a symbolic link are its target, which a feature
        // records. Those of other files are not.
        let mut object = FileObject::new(NameBuf::new("f").unwrap());
        object.put_contents(vec![ContentsObject::new(ContentsLocation::Literal(b"t".to_vec()))]);
        assert_eq!(object.stated_features(), Features::NONE);
        object.set_inode_type(InodeType::Symlink);
        assert_eq!(object.stated_features(), Features::SYMLINK);
        // What a reader filled in does not count.
        let mut object = FileObject::new(NameBuf::new("f").unwrap());
        object.set_size(Some(0));
        object.set_sha256(Some(Sha256::EMPTY));
        let mut marks = FilledIn::default();
        marks.insert(Field::Size);
        object.set_own_filled_in(marks);
        assert_eq!(object.stated_features(), Features::SHA256);
        marks.insert(Field::Sha256);
        object.set_own_filled_in(marks);
        assert_eq!(object.stated_features(), Features::NONE);
        // The fields of the root file object, its inode attributes among
        // them.
        assert_eq!(RootObject::default().stated_features(), Features::NONE);
        let cases: [(Give<RootObject>, Features); 6] = [
            (|r| r.file_system.uuid = Some(UUID), Features::FS_UUID),
            (|r| r.file_system.label = Some("ESP".into()), Features::FS_LABEL),
            (|r| r.file_system.fat_serial = Some(FatSerial(1)), Features::FAT_SERIAL),
            (|r| r.gpt_disk_uuid = Some(UUID), Features::GPT_DISK_UUID),
            (|r| r.inode.set_mtime_nsec(Some(0)), Features::MTIME),
            (|r| r.inode.set_flag_no_cow(Some(false)), Features::FLAG_NO_COW),
        ];
        for (set, feature) in cases {
            let mut root = RootObject::default();
            set(&mut root);
            assert_eq!(root.stated_features(), feature, "{:?}", root);
        }
        // order and features describe the manifest, no feature records
        // them.
        let mut root = RootObject::default();
        (root.order, root.features) = (Some(Order::Codepoint), Features::ALL);
        assert_eq!(root.stated_features(), Features::NONE);
    }

    /// What an object keeps as the features it states is what its fields
    /// state. Every combination of the fields of the inode attributes, of
    /// the fields the object has itself and of the fields of a partition is
    /// given the way a caller gives it: in the order of the table to an
    /// object that has none of the other fields, and the other way around
    /// to one that has them all. The object is asked as it is, with what a
    /// reader fills in for the fields it lacks, and as each field is taken
    /// away again.
    #[test]
    fn keeps_the_features_of_every_combination_of_fields() {
        const UUID: Uuid = Uuid::new([1; Uuid::SIZE]);
        /// A field: its feature, how a caller gives it and how it takes it
        /// away.
        type Part = (Features, Give<FileObject>, Give<FileObject>);
        /// Gives the partition of `object` a field.
        fn partition(object: &mut FileObject, give: Give<GptPartition>) {
            let mut gpt = object.take_gpt().unwrap_or_default();
            give(&mut gpt);
            object.set_gpt(Some(gpt));
        }
        /// Takes a field of the partition of `object` away.
        fn unpartition(object: &mut FileObject, take: Give<GptPartition>) {
            take(object.gpt_mut().unwrap());
        }
        let inode: [Part; 13] = [
            (
                Features::MODE,
                |o| o.inode_mut().set_mode(Mode::new(0o644).ok()),
                |o| o.inode_mut().set_mode(None),
            ),
            (
                Features::UID,
                |o| o.inode_mut().set_uid(Some(1)),
                |o| o.inode_mut().set_uid(None),
            ),
            (
                Features::GID,
                |o| o.inode_mut().set_gid(Some(2)),
                |o| o.inode_mut().set_gid(None),
            ),
            (
                Features::USER_NAME,
                |o| o.inode_mut().set_user_name(Some("u".into())),
                |o| o.inode_mut().set_user_name(None),
            ),
            (
                Features::GROUP_NAME,
                |o| o.inode_mut().set_group_name(Some("g".into())),
                |o| o.inode_mut().set_group_name(None),
            ),
            (
                Features::MTIME,
                |o| o.inode_mut().set_mtime(UNIX_EPOCH),
                |o| o.inode_mut().set_mtime_nsec(None),
            ),
            (
                Features::USER_XATTR,
                |o| drop(o.inode_mut().add_user_xattr("a", b"b")),
                |o| o.inode_mut().set_user_xattrs(None),
            ),
            (
                Features::READ_ONLY,
                |o| o.inode_mut().set_read_only(Some(false)),
                |o| o.inode_mut().set_read_only(None),
            ),
            (
                Features::FLAG_APPEND_ONLY,
                |o| o.inode_mut().set_flag_append_only(Some(true)),
                |o| o.inode_mut().set_flag_append_only(None),
            ),
            (
                Features::FLAG_IMMUTABLE,
                |o| o.inode_mut().set_flag_immutable(Some(false)),
                |o| o.inode_mut().set_flag_immutable(None),
            ),
            (
                Features::FLAG_NO_ATIME,
                |o| o.inode_mut().set_flag_no_atime(Some(true)),
                |o| o.inode_mut().set_flag_no_atime(None),
            ),
            (
                Features::FLAG_NO_COW,
                |o| o.inode_mut().set_flag_no_cow(Some(false)),
                |o| o.inode_mut().set_flag_no_cow(None),
            ),
            (
                Features::FLAG_NO_DUMP,
                |o| o.inode_mut().set_flag_no_dump(Some(true)),
                |o| o.inode_mut().set_flag_no_dump(None),
            ),
        ];
        // The contents objects are a field of a feature on a symbolic link
        // only. What makes the object one is a part of its own, which
        // belongs to no feature.
        let own: [Part; 10] = [
            (Features::SIZE, |o| o.set_size(Some(6)), |o| o.set_size(None)),
            (
                Features::SHA256,
                |o| o.set_sha256(Some(Sha256::digest(b"target"))),
                |o| o.set_sha256(None),
            ),
            (
                Features::SYMLINK,
                |o| o.set_contents(vec![ContentsObject::new(ContentsLocation::Literal(b"target".to_vec()))]),
                |o| drop(o.take_contents()),
            ),
            (
                Features::NONE,
                |o| o.set_inode_type(InodeType::Symlink),
                |o| o.set_inode_type(InodeType::Regular),
            ),
            (
                Features::HARDLINK,
                |o| o.set_inode_token(NonZeroU64::new(1)),
                |o| o.set_inode_token(None),
            ),
            (Features::DEVICE, |o| o.set_major(Some(8)), |o| o.set_major(None)),
            (Features::DEVICE, |o| o.set_minor(Some(1)), |o| o.set_minor(None)),
            (
                Features::FLAG_ARCHIVE,
                |o| o.set_flag_archive(Some(true)),
                |o| o.set_flag_archive(None),
            ),
            (
                Features::FLAG_HIDDEN,
                |o| o.set_flag_hidden(Some(false)),
                |o| o.set_flag_hidden(None),
            ),
            (
                Features::FLAG_SYSTEM,
                |o| o.set_flag_system(Some(true)),
                |o| o.set_flag_system(None),
            ),
        ];
        let partitions: [Part; 6] = [
            (
                Features::GPT_LABEL,
                |o| partition(o, |gpt| gpt.set_label(Some("esp".into()))),
                |o| unpartition(o, |gpt| gpt.set_label(None)),
            ),
            (
                Features::GPT_UUID,
                |o| partition(o, |gpt| gpt.set_uuid(Some(UUID))),
                |o| unpartition(o, |gpt| gpt.set_uuid(None)),
            ),
            (
                Features::GPT_TYPE_UUID,
                |o| partition(o, |gpt| gpt.set_type_uuid(Some(UUID))),
                |o| unpartition(o, |gpt| gpt.set_type_uuid(None)),
            ),
            (
                Features::GPT_FLAGS,
                |o| partition(o, |gpt| gpt.set_flags(Some(0))),
                |o| unpartition(o, |gpt| gpt.set_flags(None)),
            ),
            (
                Features::GPT_FLAG_NO_AUTO,
                |o| partition(o, |gpt| gpt.set_flag_no_auto(Some(false))),
                |o| unpartition(o, |gpt| gpt.set_flag_no_auto(None)),
            ),
            (
                Features::GPT_FLAG_GROW_FILE_SYSTEM,
                |o| partition(o, |gpt| gpt.set_flag_grow_file_system(Some(true))),
                |o| unpartition(o, |gpt| gpt.set_flag_grow_file_system(None)),
            ),
        ];
        // One table of them all, with a bit for each in what is given.
        let fields: Vec<Part> = [&inode[..], &own[..], &partitions[..]].concat();
        let parts = [
            0..inode.len(),
            inode.len()..inode.len() + own.len(),
            inode.len() + own.len()..fields.len(),
        ];
        let bit = |feature: Features| 1 << fields.iter().position(|part| part.0 == feature).unwrap();
        let (contents, symlink): (usize, usize) = (bit(Features::SYMLINK), bit(Features::NONE));
        // Every feature a file object has a field of is in the table.
        let every = fields.iter().fold(Features::NONE, |every, part| every | part.0);
        let root_features = RootObject::FEATURE_FIELDS
            .iter()
            .fold(Features::NONE, |every, (_, feature)| every | *feature);
        assert_eq!(every, Features::ALL.without(root_features));
        // The features the fields `given` state.
        let stated = |given: usize| {
            fields
                .iter()
                .enumerate()
                .filter(|(index, _)| given & (1 << index) != 0)
                .filter(|(index, _)| 1 << index != contents || given & symlink != 0)
                .fold(Features::NONE, |stated, (_, part)| stated | part.0)
        };
        let check = |object: &FileObject, given: usize| {
            assert_eq!(object.stated_features(), stated(given), "{:#x}: {:?}", given, object);
            assert_eq!(object.stated_features(), stated_by_the_fields(object), "{:#x}", given);
        };
        // Miri runs the tests of this file too, and takes long for every
        // object: there it gets every 61st combination of each part.
        let stride = if cfg!(miri) { 61 } else { 1 };
        for part in parts {
            let own = ((1 << part.len()) - 1) << part.start;
            let others = ((1 << fields.len()) - 1) & !own;
            for combination in (0..1 << part.len()).step_by(stride) {
                for rest in [0, others] {
                    let mut given: usize = rest | (combination << part.start);
                    let mut object = FileObject::new(NameBuf::new("f").unwrap());
                    // The type of a symbolic link comes after its target
                    // the one way and before it the other.
                    let mut order: Vec<usize> = (0..fields.len()).collect();
                    if rest != 0 {
                        order.reverse();
                    }
                    for index in order {
                        if given & (1 << index) != 0 {
                            fields[index].1(&mut object);
                        }
                    }
                    check(&object, given);
                    // What a reader fills in states nothing.
                    object.fill_in(Features::ALL);
                    object.fill_in_data(SizeAndHash {
                        size: Some(6),
                        sha256: Some(Sha256::digest(b"target")),
                    });
                    check(&object, given);
                    assert_eq!(object.clone(), object);
                    for index in part.clone() {
                        if given & (1 << index) != 0 {
                            fields[index].2(&mut object);
                            given &= !(1 << index);
                            check(&object, given);
                        }
                    }
                }
            }
        }
    }

    /// The features an object keeps stay those of its fields through any
    /// sequence of calls that change it: the setters and takers of a file
    /// object, of its inode attributes and of a partition, what a reader,
    /// a walk and the manifest builder set and fill in, retain_features(),
    /// fill_in(), a part that is put in whole and a clone. The calls are
    /// the same every time.
    #[test]
    fn keeps_the_features_through_any_sequence_of_calls() {
        const TYPES: [InodeType; 7] = [
            InodeType::Regular,
            InodeType::Directory,
            InodeType::Symlink,
            InodeType::Fifo,
            InodeType::CharDevice,
            InodeType::BlockDevice,
            InodeType::Socket,
        ];
        const STATES: [Option<bool>; 3] = [None, Some(false), Some(true)];
        const UUID: Uuid = Uuid::new([1; Uuid::SIZE]);
        /// What a call draws on: the numbers of xorshift64, which are the
        /// same every time.
        struct Numbers(u64);
        impl Numbers {
            /// The next number, below `below`.
            fn below(&mut self, below: usize) -> usize {
                self.0 ^= self.0 << 13;
                self.0 ^= self.0 >> 7;
                self.0 ^= self.0 << 17;
                (self.0 % below as u64) as usize
            }
            /// One of two.
            fn some(&mut self) -> bool {
                self.below(2) == 0
            }
            /// A value, or none where a setter is to take one away.
            fn value<T>(&mut self, value: T) -> Option<T> {
                (self.below(3) != 0).then_some(value)
            }
            /// A state of a flag, or none.
            fn flag(&mut self) -> Option<bool> {
                STATES[self.below(STATES.len())]
            }
            /// Some of the features.
            fn features(&mut self) -> Features {
                Features::ALL
                    .names()
                    .map(|name| name.parse().unwrap())
                    .filter(|_| self.some())
                    .fold(Features::NONE, |features, feature: Features| features | feature)
            }
            /// What an object says about the flags of one kind: some
            /// given, some filled in.
            fn states<F: FlagSet>(&mut self) -> FlagStates<F> {
                let mut states = FlagStates::default();
                for &(flag, _, feature) in F::FIELDS {
                    match self.flag() {
                        Some(set) => states.put(flag, self.value(set)),
                        None => states.fill_in(feature, InodeType::Regular),
                    }
                }
                states
            }
            /// Some of the marks of `fields`.
            fn marks(&mut self, fields: [Field; 2]) -> FilledIn {
                let mut marks = FilledIn::default();
                for field in fields {
                    if self.some() {
                        marks.insert(field);
                    }
                }
                marks
            }
            /// A target of a symbolic link, or no contents objects.
            fn contents(&mut self) -> Vec<ContentsObject> {
                let target = ContentsObject::new(ContentsLocation::Literal(b"t".to_vec()));
                self.value(target).into_iter().collect()
            }
        }
        /// Changes the partition of `object`, where it has one.
        fn partition(object: &mut FileObject, change: impl FnOnce(&mut GptPartition)) {
            if let Some(gpt) = object.gpt_mut() {
                change(gpt);
            }
        }
        type Call = fn(&mut FileObject, &mut Numbers);
        let calls: [Call; 55] = [
            // What a caller calls of a file object.
            |o, n| o.set_inode_type(TYPES[n.below(TYPES.len())]),
            |o, n| o.set_size(n.value(1)),
            |o, n| o.set_sha256(n.value(Sha256::digest(b"t"))),
            |o, n| o.set_contents(n.contents()),
            |o, _| drop(o.take_contents()),
            |o, n| o.set_inode_token(n.value(NonZeroU64::MIN)),
            |o, n| o.set_major(n.value(1)),
            |o, n| o.set_minor(n.value(1)),
            |o, n| o.set_gpt(n.value(GptPartition::default())),
            |o, _| drop(o.take_gpt()),
            |o, n| o.set_flag_archive(n.flag()),
            |o, n| o.set_flag_hidden(n.flag()),
            |o, n| o.set_flag_system(n.flag()),
            |o, n| o.retain_features(n.features()),
            |o, _| o.set_name(NameBuf::new("g").unwrap()),
            |o, n| {
                o.set_validity_window(ValidityWindow {
                    valid_since_usec: n.below(2) as u64,
                    ..ValidityWindow::default()
                })
            },
            |o, _| *o = o.clone(),
            // Of its partition, where it has one.
            |o, n| partition(o, |gpt| gpt.set_label(n.value("l".into()))),
            |o, n| partition(o, |gpt| gpt.set_uuid(n.value(UUID))),
            |o, n| partition(o, |gpt| gpt.set_type_uuid(n.value(UUID))),
            |o, n| partition(o, |gpt| gpt.set_flags(n.value(0))),
            |o, n| partition(o, |gpt| gpt.set_flag_no_auto(n.flag())),
            |o, n| partition(o, |gpt| gpt.set_flag_grow_file_system(n.flag())),
            // Of its inode attributes.
            |o, n| o.inode_mut().set_mode(n.value(Mode::from_bits_truncate(0o644))),
            |o, n| o.inode_mut().set_uid(n.value(1)),
            |o, n| o.inode_mut().set_gid(n.value(1)),
            |o, n| o.inode_mut().set_user_name(n.value("u".into())),
            |o, n| o.inode_mut().set_group_name(n.value("g".into())),
            |o, n| o.inode_mut().set_mtime_nsec(n.value(1)),
            // A time before the epoch leaves the attributes without one.
            |o, n| {
                let time = [UNIX_EPOCH, UNIX_EPOCH - Duration::from_secs(1)][n.below(2)];
                o.inode_mut().set_mtime(time);
            },
            |o, n| o.inode_mut().set_user_xattrs(n.value(BTreeMap::new())),
            |o, _| drop(o.inode_mut().add_user_xattr("a", b"v")),
            |o, _| drop(o.inode_mut().remove_user_xattr("a")),
            |o, n| o.inode_mut().set_read_only(n.flag()),
            |o, n| o.inode_mut().set_flag_append_only(n.flag()),
            |o, n| o.inode_mut().set_flag_immutable(n.flag()),
            |o, n| o.inode_mut().set_flag_no_atime(n.flag()),
            |o, n| o.inode_mut().set_flag_no_cow(n.flag()),
            |o, n| o.inode_mut().set_flag_no_dump(n.flag()),
            // Inode attributes that are put in whole bring their own.
            |o, n| {
                let mut inode = InodeAttributes::default();
                inode.set_uid(n.value(2));
                inode.set_flag_no_dump(n.flag());
                *o.inode_mut() = inode;
            },
            // What a reader, a walk and the manifest builder call.
            |o, n| o.fill_in(n.features()),
            |o, n| o.put_contents(n.contents()),
            |o, n| {
                if let Some(contents) = o.contents_mut().first_mut() {
                    contents.set_offset(n.below(2) as u64);
                }
            },
            |o, n| {
                o.fill_in_data(SizeAndHash {
                    size: n.value(1),
                    sha256: n.value(Sha256::digest(b"t")),
                })
            },
            |o, _| o.fill_in_from_contents(),
            |o, n| o.set_dos_flags(n.states()),
            |o, n| o.inode_mut().set_flags(n.states()),
            |o, n| o.set_own_filled_in(n.marks([Field::Size, Field::Sha256])),
            |o, n| {
                o.inode_mut()
                    .set_own_filled_in(n.marks([Field::ReadOnly, Field::ExtendedAttributes]))
            },
            |o, n| o.gpt_or_insert_default().set_flags(n.value(0)),
            |o, n| o.validity_window_mut().set_valid_since_usec(n.below(2) as u64),
            // The types that a target counts on and does not, the size and
            // the target itself, once more each: they are called most.
            |o, _| o.set_inode_type(InodeType::Symlink),
            |o, _| o.set_inode_type(InodeType::Regular),
            |o, _| o.set_size(Some(1)),
            |o, _| o.set_contents(vec![ContentsObject::new(ContentsLocation::Literal(b"t".to_vec()))]),
        ];
        // Miri runs the tests of this file too, and takes long for every
        // call.
        let (objects, calls_of_each) = if cfg!(miri) { (4, 100) } else { (400, 250) };
        let mut numbers = Numbers(0x9e37_79b9_7f4a_7c15);
        let mut count = 0;
        for _ in 0..objects {
            let mut object = FileObject::new(NameBuf::new("f").unwrap());
            for _ in 0..calls_of_each {
                let call = numbers.below(calls.len());
                calls[call](&mut object, &mut numbers);
                count += 1;
                assert_eq!(
                    object.stated_features(),
                    stated_by_the_fields(&object),
                    "after {} calls, the last one call {}: {:?}",
                    count,
                    call,
                    object
                );
                // A root file object with these inode attributes states
                // the same for them, and is asked for its own fields.
                let mut root = RootObject::default();
                *root.inode_mut() = object.inode().clone();
                root.file_system_mut().set_uuid(numbers.value(UUID));
                root.file_system_mut().set_label(numbers.value("l".into()));
                root.file_system_mut().set_fat_serial(numbers.value(FatSerial::new(1)));
                root.set_gpt_disk_uuid(numbers.value(UUID));
                let by_the_fields = root
                    .feature_fields()
                    .fold(Features::NONE, |features, (_, feature)| features | feature);
                assert_eq!(
                    root.stated_features(),
                    by_the_fields,
                    "after {} calls: {:?}",
                    count,
                    root
                );
            }
        }
    }

    /// retain_features() leaves an object that has every field with the
    /// fields of the features it is given: the object of a caller that set
    /// those fields alone. Every feature is dropped on its own and kept on
    /// its own.
    #[test]
    fn retains_the_fields_of_the_features() {
        const UUID: Uuid = Uuid::new([1; Uuid::SIZE]);
        /// Gives the partition of `object` a field.
        fn partition(object: &mut FileObject, give: Give<GptPartition>) {
            let mut gpt = object.take_gpt().unwrap_or_default();
            give(&mut gpt);
            object.set_gpt(Some(gpt));
        }
        // Every field of a file object that belongs to a feature, set the
        // way a caller sets it.
        let fields: [(Features, Give<FileObject>); 27] = [
            (Features::SIZE, |o| o.set_size(Some(5))),
            (Features::SHA256, |o| o.set_sha256(Some(Sha256::digest(b"hello")))),
            (Features::HARDLINK, |o| o.set_inode_token(NonZeroU64::new(1))),
            (Features::DEVICE, |o| o.set_major(Some(8))),
            (Features::DEVICE, |o| o.set_minor(Some(1))),
            (Features::GPT_LABEL, |o| {
                partition(o, |gpt| gpt.set_label(Some("esp".into())))
            }),
            (Features::GPT_UUID, |o| partition(o, |gpt| gpt.set_uuid(Some(UUID)))),
            (Features::GPT_TYPE_UUID, |o| {
                partition(o, |gpt| gpt.set_type_uuid(Some(UUID)))
            }),
            (Features::GPT_FLAGS, |o| partition(o, |gpt| gpt.set_flags(Some(0)))),
            (Features::GPT_FLAG_NO_AUTO, |o| {
                partition(o, |gpt| gpt.set_flag_no_auto(Some(false)))
            }),
            (Features::GPT_FLAG_GROW_FILE_SYSTEM, |o| {
                partition(o, |gpt| gpt.set_flag_grow_file_system(Some(true)))
            }),
            (Features::FLAG_ARCHIVE, |o| o.set_flag_archive(Some(true))),
            (Features::FLAG_HIDDEN, |o| o.set_flag_hidden(Some(false))),
            (Features::FLAG_SYSTEM, |o| o.set_flag_system(Some(true))),
            (Features::MODE, |o| o.inode_mut().set_mode(Mode::new(0o644).ok())),
            (Features::UID, |o| o.inode_mut().set_uid(Some(1))),
            (Features::GID, |o| o.inode_mut().set_gid(Some(2))),
            (Features::USER_NAME, |o| o.inode_mut().set_user_name(Some("u".into()))),
            (Features::GROUP_NAME, |o| o.inode_mut().set_group_name(Some("g".into()))),
            (Features::MTIME, |o| o.inode_mut().set_mtime_nsec(Some(3))),
            (Features::USER_XATTR, |o| {
                o.inode_mut().add_user_xattr("a", b"b");
            }),
            (Features::READ_ONLY, |o| o.inode_mut().set_read_only(Some(false))),
            (Features::FLAG_APPEND_ONLY, |o| {
                o.inode_mut().set_flag_append_only(Some(true))
            }),
            (Features::FLAG_IMMUTABLE, |o| {
                o.inode_mut().set_flag_immutable(Some(false))
            }),
            (Features::FLAG_NO_ATIME, |o| o.inode_mut().set_flag_no_atime(Some(true))),
            (Features::FLAG_NO_COW, |o| o.inode_mut().set_flag_no_cow(Some(false))),
            (Features::FLAG_NO_DUMP, |o| o.inode_mut().set_flag_no_dump(Some(true))),
        ];
        // The object of a caller that set the fields of `features` alone.
        let with = |features: Features| {
            let mut object = FileObject::new(NameBuf::new("f").unwrap());
            for (feature, give) in fields {
                if features.contains(feature) {
                    give(&mut object);
                }
            }
            object
        };
        // With every feature it has every field of the tables but the
        // target, which only a symbolic link has, and it states every flag.
        let full = with(Features::ALL);
        for (field, _) in FileObject::FEATURE_FIELDS {
            assert_eq!(full.has_feature_field(field), field != Field::Contents, "{}", field);
        }
        for (field, _) in InodeAttributes::FEATURE_FIELDS {
            assert!(full.inode.has_feature_field(field), "{}", field);
        }
        assert_eq!(
            (full.dos_flags.stated, full.inode.flags.stated),
            (DosFlags::ALL, InodeFlags::ALL)
        );
        let single = Features::ALL.names().map(|name| name.parse::<Features>().unwrap());
        for feature in single {
            let others = Features::ALL.without(feature);
            let mut dropped = full.clone();
            dropped.retain_features(others);
            assert_eq!(dropped, with(others), "{:?}", feature);
            let mut kept = full.clone();
            kept.retain_features(feature);
            assert_eq!(kept, with(feature), "{:?}", feature);
        }
        // Several features, all of them and none of them.
        let mut default = full.clone();
        default.retain_features(Features::DEFAULT);
        assert_eq!(default, with(Features::DEFAULT));
        assert_eq!(default.stated_features(), Features::DEFAULT.without(Features::SYMLINK));
        let mut all = full.clone();
        all.retain_features(Features::ALL);
        assert_eq!(all, full);
        let mut none = full.clone();
        none.retain_features(Features::NONE);
        assert_eq!(none, FileObject::new(NameBuf::new("f").unwrap()));
    }

    /// The name, the type, the validity window and the contents objects of
    /// a file that is no symbolic link belong to no feature, and
    /// retain_features() leaves them. The contents objects of a symbolic
    /// link are its target, which goes without the feature `symlink`.
    #[test]
    fn retains_what_belongs_to_no_feature() {
        use crate::testing::everything;

        let full = everything();
        let mut object = full.clone();
        object.retain_features(Features::NONE);
        let mut bare = FileObject::new(full.name().to_owned());
        bare.set_validity_window(full.validity_window);
        bare.put_contents(full.contents.to_vec());
        assert_eq!(object, bare);
        assert_eq!(
            (object.contents().len(), object.validity_window().validity()),
            (4, Validity::Revoked)
        );
        let mut link = FileObject::new(NameBuf::new("l").unwrap());
        link.set_inode_type(InodeType::Symlink);
        link.put_contents(vec![ContentsObject::new(ContentsLocation::Literal(b"target".to_vec()))]);
        let mut kept = link.clone();
        kept.retain_features(Features::SYMLINK);
        assert_eq!(kept, link);
        let mut dropped = link.clone();
        dropped.retain_features(Features::ALL.without(Features::SYMLINK));
        let mut bare = FileObject::new(NameBuf::new("l").unwrap());
        bare.set_inode_type(InodeType::Symlink);
        assert_eq!(dropped, bare);
        // The same contents objects are no target on any other file.
        for inode_type in [InodeType::Regular, InodeType::Directory] {
            let mut other = link.clone();
            other.put_inode_type(inode_type);
            let before = other.clone();
            other.retain_features(Features::NONE);
            assert_eq!(other, before, "{}", inode_type);
        }
        // A partition that was given no field is none, and so is one that
        // the crate made without a field, which has none to take away.
        let mut object = FileObject::new(NameBuf::new("f").unwrap());
        object.set_gpt(Some(GptPartition::default()));
        assert_eq!(object.gpt(), None);
        object.gpt_or_insert_default();
        object.retain_features(Features::NONE);
        assert_eq!(object.gpt(), None);
    }

    /// What a reader filled in goes with the feature of its field, as its
    /// setter takes it away, and stays with it. The size and the hash a
    /// reader filled in also go with the size, the hash or the target they
    /// follow from, as they do where one of those is set.
    #[test]
    fn retains_what_a_reader_filled_in_for_a_feature() {
        use crate::testing::{manifest, read_whole, record, sequence, EMPTY, HELLO, TRAILER};

        let read = |record: &str| read_whole(&manifest(&[record])).unwrap().objects.pop().unwrap();
        let none = FilledIn::default();
        // readOnly, the flags and the extended attributes, which a reader
        // fills in for the features of its manifest.
        let root = concat!(
            r#"{"features":["flag-hidden","flag-no-dump","read-only","user-xattr"],"#,
            r#""mediaType":"application/vnd.uapi.16.manifest"}"#
        );
        let recorded = Features::FLAG_HIDDEN | Features::FLAG_NO_DUMP | Features::READ_ONLY | Features::USER_XATTR;
        let whole = read_whole(&sequence(&[root, r#"{"name":"a"}"#, TRAILER])).unwrap();
        let filled = whole.objects.into_iter().next().unwrap();
        assert_eq!(filled.filled_in().iter().count(), 4);
        let mut same = filled.clone();
        same.retain_features(recorded);
        assert_eq!(same, filled);
        let fields: [(Features, Give<FileObject>); 4] = [
            (Features::FLAG_HIDDEN, |o| o.set_flag_hidden(None)),
            (Features::FLAG_NO_DUMP, |o| o.inode_mut().set_flag_no_dump(None)),
            (Features::READ_ONLY, |o| o.inode_mut().set_read_only(None)),
            (Features::USER_XATTR, |o| o.inode_mut().set_user_xattrs(None)),
        ];
        for (feature, unset) in fields {
            let mut object = filled.clone();
            object.retain_features(recorded.without(feature));
            let mut unset_alone = filled.clone();
            unset(&mut unset_alone);
            assert_eq!(object, unset_alone, "{:?}", feature);
            assert_eq!(object.filled_in().iter().count(), 3, "{:?}", feature);
        }
        let mut object = filled.clone();
        object.retain_features(Features::NONE);
        assert_eq!(object, FileObject::new(NameBuf::new("a").unwrap()));
        // The hash of no data, which a reader fills in for the size 0, and
        // the size 0 for that hash: each goes with its own feature.
        let empty = format!(r#"{{"name":"a","sha256":"{}"}}"#, EMPTY);
        let filled = read(r#"{"name":"a","size":0}"#);
        assert!(filled.filled_in().contains(Field::Sha256));
        let mut object = filled.clone();
        object.retain_features(Features::SIZE | Features::SHA256);
        assert_eq!(object, filled);
        object.retain_features(Features::SIZE);
        assert_eq!(
            (object.size(), object.sha256(), object.filled_in()),
            (Some(0), None, none)
        );
        let mut object = read(&empty);
        assert!(object.filled_in().contains(Field::Size));
        object.retain_features(Features::SHA256);
        assert_eq!(
            (object.size(), object.sha256(), object.filled_in()),
            (None, Some(Sha256::EMPTY), none)
        );
        // And each goes with the one it follows from.
        for (given, features) in [
            (r#"{"name":"a","size":0}"#, Features::SHA256),
            (&*empty, Features::SIZE),
        ] {
            let mut object = read(given);
            object.retain_features(features);
            assert_eq!(
                (object.size(), object.sha256(), object.filled_in()),
                (None, None, none),
                "{}",
                given
            );
        }
        // The size a contents object gives. There is no hash to take away
        // with the feature `sha256`, so the size stays with its own feature
        // and goes with it. The contents object keeps what it says.
        let filled = read(r#"{"name":"a","contents":[{"file":"blob","originalSize":3}]}"#);
        assert_eq!(
            (filled.size(), filled.filled_in().contains(Field::Size)),
            (Some(3), true)
        );
        let mut object = filled.clone();
        object.retain_features(Features::SIZE);
        assert_eq!(object, filled);
        object.retain_features(Features::NONE);
        assert_eq!((object.size(), object.filled_in()), (None, none));
        assert_eq!(object.contents(), filled.contents());
        // The size and the hash a contents object gives. One goes with the
        // other, as it does where the other is set, and the next reader
        // fills both in again.
        let filled = read(&format!(
            r#"{{"name":"a","contents":[{{"file":"blob","originalSize":5,"originalSha256":"{}"}}]}}"#,
            HELLO
        ));
        assert_eq!((filled.size(), filled.sha256()), (Some(5), HELLO.parse().ok()));
        for features in [Features::SIZE, Features::SHA256, Features::NONE] {
            let mut object = filled.clone();
            object.retain_features(features);
            assert_eq!(
                (object.size(), object.sha256(), object.filled_in()),
                (None, None, none),
                "{:?}",
                features
            );
            assert_eq!(object.contents(), filled.contents());
            assert_eq!(read(&record(&object)), filled);
        }
        // The size of the target of a symbolic link, which goes with the
        // target and with its own feature.
        let filled = read(r#"{"name":"l","type":"lnk","contents":[{"literal":"dGFyZ2V0"}]}"#);
        assert_eq!(
            (filled.size(), filled.filled_in().contains(Field::Size)),
            (Some(6), true)
        );
        let mut object = filled.clone();
        object.retain_features(Features::SIZE | Features::SYMLINK);
        assert_eq!(object, filled);
        object.retain_features(Features::SIZE);
        assert_eq!(
            (object.contents().len(), object.size(), object.filled_in()),
            (0, None, none)
        );
        let mut object = filled.clone();
        object.retain_features(Features::SYMLINK);
        assert_eq!(
            (object.contents(), object.size(), object.filled_in()),
            (filled.contents(), None, none)
        );
    }

    /// A writer refuses an object with a field of a feature its manifest
    /// does not record, and takes the object once it retains the features
    /// the manifest records.
    #[test]
    fn a_writer_takes_what_is_retained() {
        use crate::testing::{directory, everything};

        let mut device = FileObject::new(NameBuf::new("device").unwrap());
        device.set_inode_type(InodeType::CharDevice);
        device.set_major(Some(1));
        device.set_minor(Some(3));
        let mut link = FileObject::new(NameBuf::new("link").unwrap());
        link.set_inode_type(InodeType::Symlink);
        link.set_contents(vec![ContentsObject::new(ContentsLocation::Literal(b"target".to_vec()))]);
        let objects = [directory("a"), everything(), device, link];
        let single = Features::ALL.names().map(|name| name.parse::<Features>().unwrap());
        let sets = single
            .flat_map(|feature| [feature, Features::ALL.without(feature)])
            .chain([Features::NONE, Features::DEFAULT, Features::ALL]);
        for features in sets {
            let mut root = RootObject::default();
            root.set_features(features);
            let mut writer = crate::testing::begun(Vec::new(), &root).unwrap();
            for object in &objects {
                if !features.contains(object.stated_features()) {
                    let e = writer.write_file(object).unwrap_err();
                    assert_eq!(
                        e.kind(),
                        ErrorKind::Manifest(ManifestProblem::UnlistedFeature),
                        "{:?}",
                        features
                    );
                }
                let mut retained = object.clone();
                retained.retain_features(features);
                writer
                    .write_file(&retained)
                    .unwrap_or_else(|e| panic!("{:?}: {}", features, e));
            }
            writer.finish().unwrap();
        }
    }

    #[test]
    fn contents_objects() {
        let contents = ContentsObject::default();
        assert_eq!(contents.location, ContentsLocation::Implied);
        assert_eq!(
            (contents.literal(), contents.file(), contents.url()),
            (None, None, None)
        );
        let literal = ContentsObject::new(ContentsLocation::Literal(b"data".to_vec()));
        assert_eq!(literal.literal(), Some(&b"data"[..]));
        assert_eq!((literal.file(), literal.url(), literal.offset), (None, None, 0));
        let file = ContentsObject::new(ContentsLocation::File(FilePathBuf::new("blob").unwrap()));
        assert_eq!(file.file().map(FilePath::as_str), Some("blob"));
        let url = ContentsObject::new(ContentsLocation::Url("https://example.com/x".to_string()));
        assert_eq!(url.url(), Some("https://example.com/x"));
    }

    /// The extended attributes and the HTTP header fields come out as they
    /// went in, the attributes in the order of their names.
    #[test]
    fn lists() {
        let mut inode = InodeAttributes::default();
        assert!(inode.user_xattrs().is_none());
        assert_eq!(inode.user_xattr_value("a"), None);
        inode.set_user_xattrs(Some(BTreeMap::from([
            ("b".to_string(), b"2".to_vec()),
            ("a".to_string(), Vec::new()),
        ])));
        let listed: Vec<(&str, &[u8])> = inode.user_xattrs().unwrap().collect();
        assert_eq!(listed, [("a", &b""[..]), ("b", &b"2"[..])]);
        assert_eq!(inode.user_xattrs().map(|xattrs| xattrs.len()), Some(2));
        assert_eq!(
            (inode.user_xattr_value("b"), inode.user_xattr_value("c")),
            (Some(&b"2"[..]), None)
        );
        // None of them, which says that the file has none.
        inode.set_user_xattrs(Some(BTreeMap::new()));
        assert_eq!(inode.user_xattrs().map(|xattrs| xattrs.len()), Some(0));
        let mut contents = ContentsObject::new(ContentsLocation::Url("https://example.com/x".to_string()));
        contents
            .set_http_headers(vec![("X-B".into(), "2".into()), ("X-A".into(), "1".into())])
            .unwrap();
        let headers: Vec<(&str, &str)> = contents.http_headers().collect();
        assert_eq!(headers, [("X-B", "2"), ("X-A", "1")]);
        // A name that comes twice, whatever its case, is refused, as it is
        // in C, and the object stays as it is.
        let twice = vec![("X-C".into(), "3".into()), ("x-c".into(), "4".into())];
        let e = contents.set_http_headers(twice).unwrap_err();
        assert_eq!(
            (e.kind(), e.field()),
            (ErrorKind::InvalidArgument, Some(Field::HttpHeaders))
        );
        let headers: Vec<(&str, &str)> = contents.http_headers().collect();
        assert_eq!(headers, [("X-B", "2"), ("X-A", "1")]);
        // A field is added after those there are, or takes the place of
        // the one of its name, whatever its case, as it does in C. Adding
        // it again changes nothing.
        for _ in 0..2 {
            contents.add_http_header("X-C".into(), "3".into());
            contents.add_http_header("x-b".into(), "4".into());
            let headers: Vec<(&str, &str)> = contents.http_headers().collect();
            assert_eq!(headers, [("x-b", "4"), ("X-A", "1"), ("X-C", "3")]);
        }
        contents.set_http_headers(Vec::new()).unwrap();
        assert_eq!(contents.http_headers().len(), 0);
        contents.add_http_header("X-A".into(), String::new());
        let headers: Vec<(&str, &str)> = contents.http_headers().collect();
        assert_eq!(headers, [("X-A", "")]);
    }

    /// An add finds the field of a name among many, whatever its case:
    /// among fields that were added one at a time, among fields that were
    /// set, and in a copy. Fields compare and show as a list of them,
    /// whether they were added or set.
    #[test]
    fn header_fields_by_name() {
        let url = || ContentsObject::new(ContentsLocation::Url("https://example.com/x".into()));
        let fields: Vec<(String, String)> = (0..300).map(|i| (format!("X-Field-{i}"), i.to_string())).collect();
        let mut added = url();
        for (name, value) in &fields {
            added.add_http_header(name.clone(), value.clone());
        }
        let mut set = url();
        set.set_http_headers(fields.clone()).unwrap();
        assert_eq!(added, set);
        let listed = |contents: &ContentsObject| format!("{:?}", contents.http_headers.to_vec());
        assert_eq!(format!("{:?}", added.http_headers), listed(&added));
        assert_eq!(format!("{:?}", set.http_headers), listed(&set));
        let mut copy = added.clone();
        let mut expected: Vec<(&str, &str)> = fields.iter().map(|(name, value)| (&**name, &**value)).collect();
        expected[7] = ("x-FIELD-7", "a");
        expected[299] = ("x-field-299", "b");
        expected.push(("X-Field-300", "c"));
        for contents in [&mut added, &mut set, &mut copy] {
            contents.add_http_header("x-FIELD-7".into(), "a".into());
            contents.add_http_header("X-Field-300".into(), "c".into());
            contents.add_http_header("x-field-299".into(), "b".into());
            let headers: Vec<(&str, &str)> = contents.http_headers().collect();
            assert_eq!(headers, expected);
        }
        assert_eq!(added, set);
        assert_eq!(added, copy);
    }

    /// Only a symbolic link has a target: the literal the manifest carries
    /// whole for it, which set_symlink_target() gives it and None takes
    /// away. An object of another type takes none, and stays as it was.
    #[test]
    fn symlink_targets() {
        let literal = |bytes: &[u8]| ContentsObject::new(ContentsLocation::Literal(bytes.to_vec()));
        let mut file = FileObject::new(NameBuf::new("x").unwrap());
        let e = file.set_symlink_target(Some(b"to".to_vec())).unwrap_err();
        assert_eq!(
            (e.kind(), e.field(), e.name()),
            (ErrorKind::InvalidArgument, None, Some("x"))
        );
        assert!(file.contents().is_empty() && file.symlink_target().is_none());
        file.add_contents_object(literal(b"data"));
        assert_eq!(file.symlink_target(), None);
        assert!(file.set_symlink_target(None).is_err());
        assert_eq!(file.contents().len(), 1);
        let mut directory = FileObject::new(NameBuf::new("d").unwrap());
        directory.set_inode_type(InodeType::Directory);
        assert!(directory.set_symlink_target(Some(b"to".to_vec())).is_err());
        assert!(directory.contents().is_empty());

        let mut link = FileObject::new(NameBuf::new("l").unwrap());
        link.set_inode_type(InodeType::Symlink);
        assert_eq!(link.symlink_target(), None);
        link.set_symlink_target(Some(b"t\0\xff".to_vec())).unwrap();
        assert_eq!(link.symlink_target(), Some(&b"t\0\xff"[..]));
        assert_eq!(link.contents().len(), 1);
        assert_eq!(link.contents()[0].literal(), Some(&b"t\0\xff"[..]));
        assert_eq!(link.size(), Some(3));
        assert!(link.filled_in().contains(Field::Size));
        assert!(link.stated_features().contains(Features::SYMLINK));
        link.set_symlink_target(Some(Vec::new())).unwrap();
        assert_eq!(link.symlink_target(), Some(&b""[..]));
        link.set_symlink_target(None).unwrap();
        assert_eq!(link.symlink_target(), None);
        assert!(link.contents().is_empty() && link.size().is_none());
        assert!(!link.stated_features().contains(Features::SYMLINK));
        link.set_symlink_target(Some(Vec::new())).unwrap();
        // Neither a part of a literal, nor one in an encoding, nor a file
        // is a target the manifest carries whole as it is. The first
        // literal that is one is the target.
        let part = ContentsObject {
            offset: 1,
            ..literal(b"xto")
        };
        let encoded = ContentsObject {
            encoding: Some("gzip".into()),
            ..literal(b"gz")
        };
        let in_file = ContentsObject::new(ContentsLocation::File(FilePathBuf::new("a").unwrap()));
        link.set_contents(vec![part, encoded, in_file]);
        assert_eq!(link.symlink_target(), None);
        link.add_contents_object(literal(b"to"));
        link.add_contents_object(literal(b"no"));
        assert_eq!(link.symlink_target(), Some(&b"to"[..]));
        // Nor is one of another size than the object gives.
        link.set_size(Some(3));
        assert_eq!(link.symlink_target(), None);
        link.set_size(Some(2));
        assert_eq!(link.symlink_target(), Some(&b"to"[..]));
    }

    /// The fields of a partition change in place, and come out whole. A
    /// partition without any of them is none.
    #[test]
    fn gpt_in_place() {
        let mut object = FileObject::new(NameBuf::new("a").unwrap());
        assert!(object.gpt_mut().is_none());
        object.set_gpt(Some(GptPartition::default()));
        assert!(object.gpt_mut().is_none());
        let mut partition = GptPartition::default();
        partition.set_uuid(Some(Uuid::new([1; Uuid::SIZE])));
        object.set_gpt(Some(partition));
        object.gpt_mut().unwrap().set_label(Some("esp".to_string()));
        assert_eq!(object.gpt().and_then(GptPartition::label), Some("esp"));
        let gpt = object.take_gpt().unwrap();
        assert_eq!((gpt.label(), object.gpt()), (Some("esp"), None));
    }

    /// A partition whose fields are taken away in place is none, as one
    /// that is set without any is: the object equals one without a
    /// partition, and a writer takes both as the same object.
    #[test]
    fn emptied_partitions_are_none() {
        let plain = FileObject::new(NameBuf::new("a").unwrap());
        let mut emptied = plain.clone();
        let mut partition = GptPartition::default();
        partition.set_label(Some("x".to_string()));
        emptied.set_gpt(Some(partition));
        assert_ne!(emptied, plain);
        emptied.gpt_mut().unwrap().set_label(None);
        assert!(emptied.gpt_mut().is_none());
        assert_eq!(emptied.gpt(), None);
        assert_eq!(emptied, plain);
        assert!(emptied.eq_ignore_filled_in(&plain));
        let mut writer = crate::ManifestOptions::new().open(Vec::new()).unwrap();
        writer.add_object(&plain).unwrap();
        writer.add_object(&emptied).unwrap();
        let (out, report) = writer.finish().unwrap();
        assert_eq!(report.files(), 1);
        let objects = crate::testing::read_whole(&out).unwrap().objects;
        assert_eq!((objects.len(), &objects[0]), (1, &plain));
        assert_eq!(emptied.take_gpt(), None);
    }

    /// A value that is set drops the sizes and hashes a reader filled in on
    /// the same object, and leaves the ones the record gives.
    #[test]
    fn setters_drop_what_a_reader_filled_in() {
        use crate::testing::{manifest, read_whole, record, sequence, EMPTY, HELLO, TRAILER};

        let read = |record: &str| read_whole(&manifest(&[record])).unwrap().objects.pop().unwrap();
        let hello: Option<Sha256> = HELLO.parse().ok();
        let none = FilledIn::default();
        // The size 0 a reader fills in for the hash of no data, and the
        // hash of no data for the size 0.
        let mut object = read(&format!(r#"{{"name":"a","sha256":"{}"}}"#, EMPTY));
        assert_eq!(
            (object.size(), object.filled_in().contains(Field::Size)),
            (Some(0), true)
        );
        object.set_sha256(hello);
        assert_eq!(
            (object.size(), object.sha256(), object.filled_in()),
            (None, hello, none)
        );
        assert_eq!(record(&object), format!(r#"{{"name":"a","sha256":"{}"}}"#, HELLO));
        let mut object = read(r#"{"name":"a","size":0}"#);
        assert!(object.filled_in().contains(Field::Sha256));
        object.set_size(Some(5));
        assert_eq!(
            (object.size(), object.sha256(), object.filled_in()),
            (Some(5), None, none)
        );
        // The size a contents object gives, which contents that are set
        // fill in again.
        let mut object = read(r#"{"name":"a","contents":[{"file":"blob","originalSize":3}]}"#);
        assert_eq!(object.size(), Some(3));
        let mut contents = object.take_contents();
        assert_eq!((object.size(), object.filled_in()), (None, none));
        contents[0].set_original_size(Some(7));
        object.set_contents(contents);
        assert_eq!(
            (
                object.size(),
                object.contents()[0].encoded_size(),
                object.filled_in().contains(Field::Size)
            ),
            (Some(7), Some(7), true)
        );
        // Contents that contradict the size the object states fill in
        // nothing, and the size stays.
        let mut object = read(r#"{"name":"a","size":3,"contents":[{"file":"blob","originalSize":3}]}"#);
        let mut contents = object.take_contents();
        contents[0].set_original_size(Some(7));
        object.set_contents(contents);
        assert_eq!((object.size(), object.filled_in()), (Some(3), none));
        // What the record gives stays.
        let mut object = read(&format!(r#"{{"name":"a","size":5,"sha256":"{}"}}"#, HELLO));
        object.set_size(Some(5));
        assert_eq!((object.size(), object.sha256()), (Some(5), hello));
        // Without an encoding the encoded size is the original size, and a
        // literal gives both.
        let object = read(r#"{"name":"a","contents":[{"file":"blob","originalSize":3}]}"#);
        let mut contents = object.contents()[0].clone();
        assert_eq!(contents.encoded_size(), Some(3));
        assert!(contents.filled_in().contains(Field::EncodedSize));
        contents.set_original_size(Some(7));
        assert_eq!(
            (contents.encoded_size(), contents.original_size(), contents.filled_in()),
            (None, Some(7), none)
        );
        let mut contents = object.contents()[0].clone();
        contents.set_encoding(Some("gzip".to_string()));
        assert_eq!((contents.encoded_size(), contents.original_size()), (None, Some(3)));
        let object = read(r#"{"name":"a","contents":[{"literal":"aGVsbG8="}]}"#);
        let mut contents = object.contents()[0].clone();
        assert_eq!((contents.encoded_size(), contents.original_size()), (Some(5), Some(5)));
        contents.set_location(ContentsLocation::File(FilePathBuf::new("blob").unwrap()));
        assert_eq!(
            (contents.encoded_size(), contents.original_size(), contents.filled_in()),
            (None, None, none)
        );
        // readOnly, which the object notes with its own marks.
        let root = r#"{"features":["read-only"],"mediaType":"application/vnd.uapi.16.manifest"}"#;
        let whole = read_whole(&sequence(&[root, r#"{"name":"a"}"#, TRAILER])).unwrap();
        let mut object = whole.objects.into_iter().next().unwrap();
        assert_eq!(object.inode().read_only(), Some(false));
        assert!(object.filled_in().contains(Field::ReadOnly));
        object.inode_mut().set_read_only(Some(false));
        assert_eq!(object.inode().read_only(), Some(false));
        assert!(!object.filled_in().contains(Field::ReadOnly));
        // The flags and the extended attributes as well.
        let root = concat!(
            r#"{"features":["flag-hidden","flag-no-dump","user-xattr"],"#,
            r#""mediaType":"application/vnd.uapi.16.manifest"}"#
        );
        let whole = read_whole(&sequence(&[root, r#"{"name":"a"}"#, TRAILER])).unwrap();
        let mut object = whole.objects.into_iter().next().unwrap();
        let filled_in: Vec<Field> = object.filled_in().iter().collect();
        assert_eq!(
            filled_in,
            [Field::ExtendedAttributes, Field::FlagHidden, Field::FlagNoDump]
        );
        object.set_flag_hidden(Some(false));
        object.inode_mut().set_flag_no_dump(Some(false));
        object.inode_mut().set_user_xattrs(Some(BTreeMap::new()));
        assert!(object.filled_in().is_empty());
        assert_eq!(
            object.stated_features(),
            Features::FLAG_HIDDEN | Features::FLAG_NO_DUMP | Features::USER_XATTR
        );
        // One extended attribute at a time as well.
        let whole = read_whole(&sequence(&[root, r#"{"name":"a"}"#, TRAILER])).unwrap();
        let mut object = whole.objects.into_iter().next().unwrap();
        let inode = object.inode_mut();
        assert_eq!(inode.remove_user_xattr("comment"), None);
        assert!(!inode.filled_in().contains(Field::ExtendedAttributes));
        assert_eq!(inode.add_user_xattr("comment", b"one"), None);
        assert_eq!(inode.add_user_xattr("comment", b"two"), Some(b"one".to_vec()));
        assert_eq!(inode.remove_user_xattr("comment"), Some(b"two".to_vec()));
        assert_eq!(inode.user_xattrs().map(|xattrs| xattrs.len()), Some(0));
    }

    /// eq_ignore_filled_in() compares every value and none of the marks of
    /// what a reader filled in, which == compares too. The objects are built
    /// with every field named, so that a new field breaks the build here
    /// until it has a case below.
    #[test]
    fn compares_the_values_without_the_marks() {
        /// Checks that each of `changes`, which changes one value, makes an
        /// object differ from `object` for `eq`, both ways around.
        fn each_differs<T: Clone + fmt::Debug>(object: &T, changes: &[Give<T>], eq: fn(&T, &T) -> bool) {
            assert!(eq(object, object));
            for change in changes {
                let mut changed = object.clone();
                change(&mut changed);
                assert!(!eq(object, &changed) && !eq(&changed, object), "{:?}", changed);
            }
        }
        let contents = ContentsObject {
            location: ContentsLocation::Literal(b"hello".to_vec()),
            http_headers: HeaderList::default(),
            encoding: None,
            encoded_size: Some(5),
            encoded_sha256: None,
            original_size: Some(5),
            original_sha256: None,
            offset: 0,
            filled_in: FilledIn::default(),
            extensions: Extensions::default(),
        };
        let inode = InodeAttributes {
            mode: Some(Mode::new(0o644).unwrap()),
            uid: Some(1),
            gid: Some(2),
            user_name: Some("u".into()),
            group_name: Some("g".into()),
            mtime_nsec: Some(3),
            user_xattrs: Some(Box::default()),
            read_only: Some(false),
            flags: FlagStates {
                stated: InodeFlags::IMMUTABLE | InodeFlags::NO_DUMP,
                set: InodeFlags::IMMUTABLE,
                filled: InodeFlags::default(),
            },
            filled_in: FilledIn::default(),
            stated: StatedFeatures(
                Features::MODE
                    | Features::UID
                    | Features::GID
                    | Features::USER_NAME
                    | Features::GROUP_NAME
                    | Features::MTIME
                    | Features::USER_XATTR
                    | Features::READ_ONLY
                    | Features::FLAG_IMMUTABLE
                    | Features::FLAG_NO_DUMP,
            ),
        };
        let object = FileObject {
            name: NameBuf::new("f").unwrap(),
            inode_type: InodeType::Regular,
            size: Some(5),
            sha256: Some(Sha256::digest(b"hello")),
            contents: vec![contents.clone()].into(),
            inode_token: NonZeroU64::new(1),
            major: None,
            minor: None,
            gpt: None,
            dos_flags: FlagStates {
                stated: DosFlags::HIDDEN,
                set: DosFlags::default(),
                filled: DosFlags::default(),
            },
            inode: inode.clone(),
            validity_window: ValidityWindow::default(),
            inherited_window: InheritedWindow::default(),
            filled_in: FilledIn::default(),
            stated: StatedFeatures(Features::SIZE | Features::SHA256 | Features::HARDLINK | Features::FLAG_HIDDEN),
            extensions: Extensions::default(),
        };
        // The features the literals name are those of their fields.
        assert_eq!(object.stated_features(), stated_by_the_fields(&object));
        let root = RootObject {
            inode: inode.clone(),
            file_system: FileSystemIdentity::default(),
            gpt_disk_uuid: None,
            order: None,
            complete: Complete::Yes,
            features: Features::DEFAULT,
            validity_window: ValidityWindow::default(),
            extensions: Extensions::default(),
        };
        each_differs(
            &contents,
            &[
                |c| c.location = ContentsLocation::Url("https://example.com/x".into()),
                |c| c.http_headers = vec![("A".into(), "b".into())].into(),
                |c| c.encoding = Some("gzip".into()),
                |c| c.encoded_size = None,
                |c| c.encoded_sha256 = Some(Sha256::EMPTY),
                |c| c.original_size = None,
                |c| c.original_sha256 = Some(Sha256::EMPTY),
                |c| c.offset = 1,
                |c| {
                    c.add_extension(ExtensionName::new("xA").unwrap(), ExtensionValue::parse("1").unwrap());
                },
            ],
            ContentsObject::eq_ignore_filled_in,
        );
        each_differs(
            &inode,
            &[
                |i| i.set_mode(None),
                |i| i.set_uid(None),
                |i| i.set_gid(None),
                |i| i.set_user_name(None),
                |i| i.set_group_name(None),
                |i| i.set_mtime_nsec(None),
                |i| i.set_user_xattrs(None),
                |i| i.set_read_only(None),
                // A flag not known any more, and one set instead of cleared.
                |i| i.set_flag_no_dump(None),
                |i| i.set_flag_no_dump(Some(true)),
            ],
            InodeAttributes::eq_ignore_filled_in,
        );
        each_differs(
            &object,
            &[
                |o| o.set_name(NameBuf::new("g").unwrap()),
                |o| o.set_inode_type(InodeType::Symlink),
                |o| o.put_size(None),
                |o| o.put_sha256(None),
                |o| o.put_contents(Vec::new()),
                |o| o.contents_mut()[0].offset = 1,
                |o| o.set_inode_token(None),
                |o| o.set_major(Some(1)),
                |o| o.set_minor(Some(1)),
                |o| o.gpt_or_insert_default().label = Some(String::new()),
                |o| o.set_flag_hidden(None),
                |o| o.set_flag_hidden(Some(true)),
                |o| o.inode.set_uid(None),
                |o| o.validity_window.validity = Validity::Revoked,
                |o| {
                    o.add_extension(ExtensionName::new("xA").unwrap(), ExtensionValue::parse("1").unwrap());
                },
            ],
            FileObject::eq_ignore_filled_in,
        );
        each_differs(
            &root,
            &[
                |r| r.inode.set_uid(None),
                |r| r.file_system.label = Some("ESP".into()),
                |r| r.gpt_disk_uuid = Some(Uuid::new([1; Uuid::SIZE])),
                |r| r.order = Some(Order::Codepoint),
                |r| r.complete = Complete::No,
                |r| r.features = Features::ALL,
                |r| r.validity_window.valid_until_usec = Some(1),
                |r| {
                    r.add_extension(ExtensionName::new("xA").unwrap(), ExtensionValue::parse("1").unwrap());
                },
            ],
            RootObject::eq_ignore_filled_in,
        );
        // The same values, filled in by a reader on one side and set on the
        // other.
        let mut filled = contents.clone();
        filled.filled_in.insert(Field::EncodedSize);
        assert!(filled.eq_ignore_filled_in(&contents) && filled != contents);
        let (mut read_only, mut xattrs) = (FilledIn::default(), FilledIn::default());
        read_only.insert(Field::ReadOnly);
        xattrs.insert(Field::ExtendedAttributes);
        let (mut filled, mut set) = (inode.clone(), inode.clone());
        filled.set_own_filled_in(read_only.union(xattrs));
        filled.fill_in(Features::FLAG_NO_COW, InodeType::Regular);
        set.set_flag_no_cow(Some(false));
        assert!(filled.eq_ignore_filled_in(&set) && filled != set);
        let (mut filled, mut set) = (object.clone(), object.clone());
        let mut size = FilledIn::default();
        size.insert(Field::Size);
        filled.set_own_filled_in(size);
        filled.contents_mut()[0].filled_in.insert(Field::OriginalSize);
        filled.inode.set_own_filled_in(read_only);
        filled.fill_in(Features::FLAG_ARCHIVE);
        set.set_flag_archive(Some(false));
        assert!(filled.eq_ignore_filled_in(&set) && filled != set);
        let mut filled = root.clone();
        filled.inode.set_own_filled_in(xattrs);
        assert!(filled.eq_ignore_filled_in(&root) && filled != root);
    }

    /// An object has the extension fields it has, in the order of their
    /// names. An add gives a name its value, a map takes the place of all of
    /// them, and a name that is no extension name has none. No feature
    /// records them.
    #[test]
    fn extension_fields() {
        let name = |name: &str| ExtensionName::new(name).unwrap();
        let value = |text: &str| ExtensionValue::parse(text).unwrap();
        let mut object = FileObject::new(NameBuf::new("f").unwrap());
        assert_eq!(object.extensions().len(), 0);
        assert_eq!(object.add_extension(name("xB"), value("1")), None);
        assert_eq!(object.add_extension(name("xA"), value(r#""a""#)), None);
        let replaced = object.add_extension(name("xB"), value("[2]"));
        assert_eq!(replaced.as_ref().map(ExtensionValue::as_str), Some("1"));
        let listed: Vec<(&str, &str)> = object
            .extensions()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        assert_eq!(listed, [("xA", r#""a""#), ("xB", "[2]")]);
        assert_eq!(object.extension_value("xB").map(ExtensionValue::as_str), Some("[2]"));
        for missing in ["xC", "xb", "xa", "name", ""] {
            assert_eq!(object.extension_value(missing), None, "{}", missing);
        }
        // What belongs to no feature stays.
        let mut retained = object.clone();
        retained.retain_features(Features::NONE);
        assert_eq!(retained, object);
        object.set_extensions(BTreeMap::from([(name("xC"), value("{}"))]));
        let names: Vec<&str> = object.extensions().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["xC"]);
        object.set_extensions(BTreeMap::new());
        assert_eq!(object.extensions().len(), 0);
        let mut root = RootObject::default();
        root.add_extension(name("xA"), value("true"));
        let mut retained = root.clone();
        retained.retain_features(Features::NONE);
        assert_eq!(retained.extensions().len(), 1);
        assert_eq!(root.extension_value("xA"), Some(&value("true")));
        let mut contents = ContentsObject::default();
        contents.add_extension(name("xA"), value("0"));
        assert_eq!(contents.extension_value("xA"), Some(&value("-0")));
        let mut signature = SignatureObject::new("pkcs7");
        signature.add_extension(name("xA"), value("[]"));
        assert_eq!(signature.extensions().len(), 1);
    }

    /// Objects compare their extension fields by the equivalence of the
    /// specification, and keep them as they were given. A signature object
    /// hashes them the same way.
    #[test]
    fn extension_fields_compare_as_values() {
        let fields = |text: &str| {
            let value = ExtensionValue::parse(text).unwrap();
            BTreeMap::from([(ExtensionName::new("xA").unwrap(), value)])
        };
        let (one, other, different) = (
            fields(r#"{"a":1,"b":null}"#),
            fields(r#" { "a" : 1.0e0 } "#),
            fields(r#"{"a":2}"#),
        );
        let file = |extensions: &BTreeMap<ExtensionName, ExtensionValue>| {
            let mut object = FileObject::new(NameBuf::new("f").unwrap());
            object.set_extensions(extensions.clone());
            object
        };
        assert_eq!(file(&one), file(&other));
        assert!(file(&one).eq_ignore_filled_in(&file(&other)));
        assert_ne!(file(&one), file(&different));
        assert!(!file(&one).eq_ignore_filled_in(&file(&different)));
        assert_ne!(file(&one), file(&BTreeMap::new()));
        assert_eq!(file(&other).extension_value("xA").unwrap().as_str(), r#"{"a":1.0e0}"#);
        let contents = |extensions: &BTreeMap<ExtensionName, ExtensionValue>| {
            let mut contents = ContentsObject::default();
            contents.set_extensions(extensions.clone());
            let mut object = FileObject::new(NameBuf::new("f").unwrap());
            object.put_contents(vec![contents]);
            object
        };
        assert_eq!(contents(&one), contents(&other));
        assert!(contents(&one).eq_ignore_filled_in(&contents(&other)));
        assert_ne!(contents(&one), contents(&different));
        let root = |extensions: &BTreeMap<ExtensionName, ExtensionValue>| {
            let mut root = RootObject::default();
            root.set_extensions(extensions.clone());
            root
        };
        assert_eq!(root(&one), root(&other));
        assert!(root(&one).eq_ignore_filled_in(&root(&other)));
        assert_ne!(root(&one), root(&different));
        let signature = |extensions: &BTreeMap<ExtensionName, ExtensionValue>| {
            let mut signature = SignatureObject::new("pkcs7");
            signature.set_extensions(extensions.clone());
            signature
        };
        let equal: HashSet<SignatureObject> = [signature(&one), signature(&other)].into();
        assert_eq!(equal.len(), 1);
        let differ: HashSet<SignatureObject> = [signature(&one), signature(&different)].into();
        assert_eq!(differ.len(), 2);
    }
}
