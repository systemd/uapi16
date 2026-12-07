// SPDX-License-Identifier: LGPL-2.1-or-later
//! File objects as the manifest builder keeps them while it sorts: in
//! bytes that are quick to write and to read back, and that say all an
//! object says. Two objects are equal if their bytes are.
//!
//! The bytes are never part of a manifest. They sit in memory or in a
//! scratch file until the objects are written in the order of the
//! manifest, and what comes back from a scratch file is checked like any
//! other input.
//!
//! An object is written into as many bytes as the one who writes it
//! allows, and no further. So an object that is larger than anything a
//! manifest holds takes no more memory here than one that fits.

use std::collections::BTreeMap;
use std::io;
use std::num::NonZeroU64;

use crate::extension::{ExtensionName, ExtensionValue, Extensions};
use crate::object::{
    ContentsLocation, ContentsObject, DosFlags, FatSerial, FileObject, FileSystemIdentity, FilledIn, FlagStates,
    GptPartition, InodeAttributes, InodeFlags, InodeType, Mode, Uuid, Validity, ValidityWindow,
};
use crate::wipe::WipedString;
use crate::{Field, FilePathBuf, NameBuf, Sha256, MAX_CONTENTS};

/// An error for bytes that are not what was written.
fn damaged() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "a scratch file of the sort was changed")
}

/// Writes the fields of an object one behind the other. Numbers are
/// little-endian, and what has no fixed length has its length in front.
pub(crate) struct PackedWriter<'a> {
    /// What the bytes are appended to.
    out: &'a mut Vec<u8>,
    /// How long that may get.
    limit: usize,
    /// Whether something did not fit and was left out.
    cut: bool,
}

impl<'a> PackedWriter<'a> {
    /// A writer that appends to `out` until it is `limit` bytes long.
    /// What does not fit then is left out, all of it, and so is everything
    /// that comes after it.
    pub(crate) fn new(out: &'a mut Vec<u8>, limit: usize) -> PackedWriter<'a> {
        PackedWriter { out, limit, cut: false }
    }

    /// Whether something was left out because it did not fit. The bytes
    /// are incomplete then.
    pub(crate) fn is_cut(&self) -> bool {
        self.cut
    }

    pub(crate) fn raw(&mut self, bytes: &[u8]) {
        if self.cut || bytes.len() > self.limit.saturating_sub(self.out.len()) {
            self.cut = true;
            return;
        }
        self.out.extend_from_slice(bytes);
    }

    pub(crate) fn u8(&mut self, value: u8) {
        self.raw(&[value]);
    }

    pub(crate) fn u16(&mut self, value: u16) {
        self.raw(&value.to_le_bytes());
    }

    pub(crate) fn u32(&mut self, value: u32) {
        self.raw(&value.to_le_bytes());
    }

    pub(crate) fn u64(&mut self, value: u64) {
        self.raw(&value.to_le_bytes());
    }

    /// Bytes with their length in front.
    pub(crate) fn bytes(&mut self, bytes: &[u8]) {
        // Nothing an object holds is as long as four gigabytes: a record
        // of it is refused long before.
        self.u32(u32::try_from(bytes.len()).unwrap_or(u32::MAX));
        self.raw(bytes);
    }

    /// The bits of `marks` whose value is there.
    fn mask<const BITS: usize>(marks: [(bool, u16); BITS]) -> u16 {
        marks
            .into_iter()
            .filter(|(there, _)| *there)
            .fold(0, |mask, (_, bit)| mask | bit)
    }

    fn flags<F: Copy>(&mut self, states: &FlagStates<F>, bits: impl Fn(F) -> u8) {
        self.raw(&[bits(states.stated), bits(states.set), bits(states.filled)]);
    }

    /// Extension fields: how many there are, then the name and the text of
    /// the value of each, each with its length in front.
    pub(crate) fn extensions<'e>(
        &mut self,
        extensions: impl ExactSizeIterator<Item = (&'e ExtensionName, &'e ExtensionValue)>,
    ) {
        self.u32(u32::try_from(extensions.len()).unwrap_or(u32::MAX));
        for (name, value) in extensions {
            self.bytes(name.as_str().as_bytes());
            self.bytes(value.as_str().as_bytes());
        }
    }
}

/// Reads the fields of an object back, and takes nothing about them for
/// granted.
pub(crate) struct PackedReader<'a>(pub(crate) &'a [u8]);

impl<'a> PackedReader<'a> {
    pub(crate) fn array<const SIZE: usize>(&mut self) -> io::Result<[u8; SIZE]> {
        let (array, rest) = self.0.split_first_chunk().ok_or_else(damaged)?;
        self.0 = rest;
        Ok(*array)
    }

    pub(crate) fn u8(&mut self) -> io::Result<u8> {
        Ok(u8::from_le_bytes(self.array()?))
    }

    pub(crate) fn u16(&mut self) -> io::Result<u16> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    pub(crate) fn u32(&mut self) -> io::Result<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    pub(crate) fn u64(&mut self) -> io::Result<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    /// Bytes that have their length in front.
    pub(crate) fn bytes(&mut self) -> io::Result<&'a [u8]> {
        let len = usize::try_from(self.u32()?).map_err(|_| damaged())?;
        let (bytes, rest) = self.0.split_at_checked(len).ok_or_else(damaged)?;
        self.0 = rest;
        Ok(bytes)
    }

    fn string(&mut self) -> io::Result<String> {
        String::from_utf8(self.bytes()?.to_vec()).map_err(|_| damaged())
    }

    /// The path of a file next to the manifest.
    fn file_path(&mut self) -> io::Result<FilePathBuf> {
        FilePathBuf::new(self.string()?).map_err(|_| damaged())
    }

    /// A mask that has no bits but those of `known`.
    fn mask(&mut self, known: u16) -> io::Result<u16> {
        let mask = self.u16()?;
        if mask & !known != 0 {
            return Err(damaged());
        }
        Ok(mask)
    }

    /// The value `read` reads, if `mask` has the bit `bit`.
    fn optional<T>(
        &mut self,
        mask: u16,
        bit: u16,
        read: impl FnOnce(&mut PackedReader<'a>) -> io::Result<T>,
    ) -> io::Result<Option<T>> {
        if mask & bit == 0 {
            return Ok(None);
        }
        read(self).map(Some)
    }

    fn flags<F: Copy + PartialEq + std::ops::BitAnd<Output = F>>(
        &mut self,
        from_bits: impl Fn(u8) -> Option<F>,
    ) -> io::Result<FlagStates<F>> {
        let [stated, set, filled] = self.array()?;
        let flags = |bits| from_bits(bits).ok_or_else(damaged);
        let (stated, set, filled) = (flags(stated)?, flags(set)?, flags(filled)?);
        // Only a flag that is stated is set or filled in.
        if (set & stated) != set || (filled & stated) != filled {
            return Err(damaged());
        }
        Ok(FlagStates { stated, set, filled })
    }

    /// Extension fields, of which there is one at least, in the order of
    /// their names, each name once. A name and a value are checked as they
    /// are where they are made.
    pub(crate) fn extensions(&mut self) -> io::Result<Extensions> {
        let count = self.u32()?;
        if count == 0 {
            return Err(damaged());
        }
        let mut extensions = BTreeMap::new();
        for _ in 0..count {
            let name = ExtensionName::new(self.string()?).map_err(|_| damaged())?;
            let text = std::str::from_utf8(self.bytes()?).map_err(|_| damaged())?;
            let value = ExtensionValue::parse(text).map_err(|_| damaged())?;
            if extensions.last_key_value().is_some_and(|(last, _)| *last >= name) {
                return Err(damaged());
            }
            extensions.insert(name, value);
        }
        Ok(Extensions::from(extensions))
    }

    /// Whether everything was read.
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl InodeType {
    /// The inode types, each at the place of its number in the bytes.
    const NUMBERED: [InodeType; 7] = [
        InodeType::Regular,
        InodeType::Directory,
        InodeType::Symlink,
        InodeType::Fifo,
        InodeType::CharDevice,
        InodeType::BlockDevice,
        InodeType::Socket,
    ];

    fn pack(self, writer: &mut PackedWriter<'_>) {
        let number = InodeType::NUMBERED.iter().position(|&numbered| numbered == self);
        // Every inode type has a number that fits into a byte.
        writer.u8(number.unwrap_or_default() as u8);
    }

    fn unpack(reader: &mut PackedReader<'_>) -> io::Result<InodeType> {
        let number = usize::from(reader.u8()?);
        InodeType::NUMBERED.get(number).copied().ok_or_else(damaged)
    }
}

impl ValidityWindow {
    pub(crate) fn pack(self, writer: &mut PackedWriter<'_>) {
        writer.u64(self.valid_since_usec);
        writer.u8(u8::from(self.valid_until_usec.is_some()));
        writer.u64(self.valid_until_usec.unwrap_or_default());
        writer.u8(u8::from(self.validity == Validity::Revoked));
    }

    pub(crate) fn unpack(reader: &mut PackedReader<'_>) -> io::Result<ValidityWindow> {
        let valid_since_usec = reader.u64()?;
        let valid_until_usec = match (reader.u8()?, reader.u64()?) {
            (0, 0) => None,
            (1, valid_until_usec) => Some(valid_until_usec),
            _ => return Err(damaged()),
        };
        let validity = match reader.u8()? {
            0 => Validity::Good,
            1 => Validity::Revoked,
            _ => return Err(damaged()),
        };
        Ok(ValidityWindow {
            valid_since_usec,
            valid_until_usec,
            validity,
        })
    }
}

impl GptPartition {
    const HAS_LABEL: u16 = 1 << 0;
    const HAS_UUID: u16 = 1 << 1;
    const HAS_TYPE_UUID: u16 = 1 << 2;
    const HAS_FLAGS: u16 = 1 << 3;
    const HAS_FLAG_NO_AUTO: u16 = 1 << 4;
    const FLAG_NO_AUTO_IS_SET: u16 = 1 << 5;
    const HAS_FLAG_GROW_FILE_SYSTEM: u16 = 1 << 6;
    const FLAG_GROW_FILE_SYSTEM_IS_SET: u16 = 1 << 7;
    /// The fields a reader filled in, each with the bit of its value.
    const FILLED_IN: [(Field, u16, u16); 3] = [
        (Field::GptFlags, GptPartition::HAS_FLAGS, 1 << 8),
        (Field::GptFlagNoAuto, GptPartition::HAS_FLAG_NO_AUTO, 1 << 9),
        (
            Field::GptFlagGrowFileSystem,
            GptPartition::HAS_FLAG_GROW_FILE_SYSTEM,
            1 << 10,
        ),
    ];
    const KNOWN: u16 = (1 << 11) - 1;

    fn pack(&self, writer: &mut PackedWriter<'_>) {
        let filled_in = |at: usize| self.filled_in.contains(GptPartition::FILLED_IN[at].0);
        writer.u16(PackedWriter::mask([
            (self.label.is_some(), GptPartition::HAS_LABEL),
            (self.uuid.is_some(), GptPartition::HAS_UUID),
            (self.type_uuid.is_some(), GptPartition::HAS_TYPE_UUID),
            (self.flags.is_some(), GptPartition::HAS_FLAGS),
            (self.flag_no_auto.is_some(), GptPartition::HAS_FLAG_NO_AUTO),
            (self.flag_no_auto == Some(true), GptPartition::FLAG_NO_AUTO_IS_SET),
            (
                self.flag_grow_file_system.is_some(),
                GptPartition::HAS_FLAG_GROW_FILE_SYSTEM,
            ),
            (
                self.flag_grow_file_system == Some(true),
                GptPartition::FLAG_GROW_FILE_SYSTEM_IS_SET,
            ),
            (filled_in(0), GptPartition::FILLED_IN[0].2),
            (filled_in(1), GptPartition::FILLED_IN[1].2),
            (filled_in(2), GptPartition::FILLED_IN[2].2),
        ]));
        if let Some(label) = &self.label {
            writer.bytes(label.as_bytes());
        }
        for uuid in [self.uuid, self.type_uuid].into_iter().flatten() {
            writer.raw(uuid.as_bytes());
        }
        if let Some(flags) = self.flags {
            writer.u64(flags);
        }
    }

    fn unpack(reader: &mut PackedReader<'_>) -> io::Result<GptPartition> {
        let mask = reader.mask(GptPartition::KNOWN)?;
        let flag = |there: u16, set: u16| match (mask & there != 0, mask & set != 0) {
            (true, set) => Ok(Some(set)),
            (false, false) => Ok(None),
            (false, true) => Err(damaged()),
        };
        // A field that was filled in is there.
        let mut filled_in = FilledIn::default();
        for (field, there, bit) in GptPartition::FILLED_IN {
            match (mask & bit != 0, mask & there != 0) {
                (true, false) => return Err(damaged()),
                (true, true) => filled_in.insert(field),
                (false, _) => {}
            }
        }
        Ok(GptPartition {
            label: reader.optional(mask, GptPartition::HAS_LABEL, PackedReader::string)?,
            uuid: reader.optional(mask, GptPartition::HAS_UUID, |reader| reader.array().map(Uuid::new))?,
            type_uuid: reader.optional(mask, GptPartition::HAS_TYPE_UUID, |reader| {
                reader.array().map(Uuid::new)
            })?,
            flags: reader.optional(mask, GptPartition::HAS_FLAGS, PackedReader::u64)?,
            flag_no_auto: flag(GptPartition::HAS_FLAG_NO_AUTO, GptPartition::FLAG_NO_AUTO_IS_SET)?,
            flag_grow_file_system: flag(
                GptPartition::HAS_FLAG_GROW_FILE_SYSTEM,
                GptPartition::FLAG_GROW_FILE_SYSTEM_IS_SET,
            )?,
            filled_in,
        })
    }
}

impl ContentsObject {
    /// The numbers of the locations of a contents object in the bytes.
    const LOCATION_IMPLIED: u8 = 0;
    const LOCATION_FILE: u8 = 1;
    const LOCATION_URL: u8 = 2;
    const LOCATION_LITERAL: u8 = 3;

    const HAS_ENCODING: u16 = 1 << 0;
    const HAS_ENCODED_SIZE: u16 = 1 << 1;
    const HAS_ENCODED_SHA256: u16 = 1 << 2;
    const HAS_ORIGINAL_SIZE: u16 = 1 << 3;
    const HAS_ORIGINAL_SHA256: u16 = 1 << 4;
    const HAS_EXTENSIONS: u16 = 1 << 5;
    const KNOWN: u16 = (1 << 6) - 1;

    fn pack(&self, writer: &mut PackedWriter<'_>) {
        match &self.location {
            ContentsLocation::Implied => writer.u8(ContentsObject::LOCATION_IMPLIED),
            ContentsLocation::File(path) => {
                writer.u8(ContentsObject::LOCATION_FILE);
                writer.bytes(path.as_str().as_bytes());
            }
            ContentsLocation::Url(url) => {
                writer.u8(ContentsObject::LOCATION_URL);
                writer.bytes(url.as_bytes());
            }
            ContentsLocation::Literal(literal) => {
                writer.u8(ContentsObject::LOCATION_LITERAL);
                writer.bytes(literal);
            }
        }
        writer.u32(u32::try_from(self.http_headers.len()).unwrap_or(u32::MAX));
        for (name, value) in self.http_headers.iter() {
            writer.bytes(name.as_bytes());
            writer.bytes(value.as_bytes());
        }
        writer.u16(PackedWriter::mask([
            (self.encoding.is_some(), ContentsObject::HAS_ENCODING),
            (self.encoded_size.is_some(), ContentsObject::HAS_ENCODED_SIZE),
            (self.encoded_sha256.is_some(), ContentsObject::HAS_ENCODED_SHA256),
            (self.original_size.is_some(), ContentsObject::HAS_ORIGINAL_SIZE),
            (self.original_sha256.is_some(), ContentsObject::HAS_ORIGINAL_SHA256),
            (!self.extensions.is_empty(), ContentsObject::HAS_EXTENSIONS),
        ]));
        if let Some(encoding) = &self.encoding {
            writer.bytes(encoding.as_bytes());
        }
        if let Some(size) = self.encoded_size {
            writer.u64(size);
        }
        if let Some(sha256) = &self.encoded_sha256 {
            writer.raw(sha256.as_bytes());
        }
        if let Some(size) = self.original_size {
            writer.u64(size);
        }
        if let Some(sha256) = &self.original_sha256 {
            writer.raw(sha256.as_bytes());
        }
        writer.u64(self.offset);
        writer.u32(self.filled_in.bits());
        if !self.extensions.is_empty() {
            writer.extensions(self.extensions());
        }
    }

    fn unpack(reader: &mut PackedReader<'_>) -> io::Result<ContentsObject> {
        let location = match reader.u8()? {
            ContentsObject::LOCATION_IMPLIED => ContentsLocation::Implied,
            ContentsObject::LOCATION_FILE => ContentsLocation::File(reader.file_path()?),
            ContentsObject::LOCATION_URL => ContentsLocation::Url(reader.string()?),
            ContentsObject::LOCATION_LITERAL => ContentsLocation::Literal(reader.bytes()?.to_vec()),
            _ => return Err(damaged()),
        };
        let headers = reader.u32()?;
        let mut http_headers = Vec::new();
        for _ in 0..headers {
            http_headers.push((reader.string()?, WipedString::from(reader.string()?)));
        }
        let mask = reader.mask(ContentsObject::KNOWN)?;
        let sha256 = |reader: &mut PackedReader<'_>| reader.array().map(Sha256::from);
        Ok(ContentsObject {
            location,
            http_headers: http_headers.into(),
            encoding: reader.optional(mask, ContentsObject::HAS_ENCODING, PackedReader::string)?,
            encoded_size: reader.optional(mask, ContentsObject::HAS_ENCODED_SIZE, PackedReader::u64)?,
            encoded_sha256: reader.optional(mask, ContentsObject::HAS_ENCODED_SHA256, sha256)?,
            original_size: reader.optional(mask, ContentsObject::HAS_ORIGINAL_SIZE, PackedReader::u64)?,
            original_sha256: reader.optional(mask, ContentsObject::HAS_ORIGINAL_SHA256, sha256)?,
            offset: reader.u64()?,
            filled_in: FilledIn::from_bits(reader.u32()?),
            extensions: reader
                .optional(mask, ContentsObject::HAS_EXTENSIONS, PackedReader::extensions)?
                .unwrap_or_default(),
        })
    }
}

impl InodeAttributes {
    const HAS_MODE: u16 = 1 << 0;
    const HAS_UID: u16 = 1 << 1;
    const HAS_GID: u16 = 1 << 2;
    const HAS_USER_NAME: u16 = 1 << 3;
    const HAS_GROUP_NAME: u16 = 1 << 4;
    const HAS_MTIME: u16 = 1 << 5;
    const HAS_XATTRS: u16 = 1 << 6;
    const HAS_READ_ONLY: u16 = 1 << 7;
    const READ_ONLY_IS_SET: u16 = 1 << 8;
    const HAS_FLAGS: u16 = 1 << 9;
    const HAS_FILLED_IN: u16 = 1 << 10;
    const KNOWN: u16 = (1 << 11) - 1;

    /// Writes the inode attributes, which a file object and the root file
    /// object both have.
    pub(crate) fn pack(&self, writer: &mut PackedWriter<'_>) {
        writer.u16(PackedWriter::mask([
            (self.mode().is_some(), InodeAttributes::HAS_MODE),
            (self.uid().is_some(), InodeAttributes::HAS_UID),
            (self.gid().is_some(), InodeAttributes::HAS_GID),
            (self.user_name().is_some(), InodeAttributes::HAS_USER_NAME),
            (self.group_name().is_some(), InodeAttributes::HAS_GROUP_NAME),
            (self.mtime_nsec().is_some(), InodeAttributes::HAS_MTIME),
            (self.user_xattr_map().is_some(), InodeAttributes::HAS_XATTRS),
            (self.read_only().is_some(), InodeAttributes::HAS_READ_ONLY),
            (self.read_only() == Some(true), InodeAttributes::READ_ONLY_IS_SET),
            (self.flags() != FlagStates::default(), InodeAttributes::HAS_FLAGS),
            (!self.own_filled_in().is_empty(), InodeAttributes::HAS_FILLED_IN),
        ]));
        if let Some(mode) = self.mode() {
            // A mode has twelve bits.
            writer.u16(mode.bits() as u16);
        }
        for id in [self.uid(), self.gid()].into_iter().flatten() {
            writer.u32(id);
        }
        for name in [self.user_name(), self.group_name()].into_iter().flatten() {
            writer.bytes(name.as_bytes());
        }
        if let Some(mtime) = self.mtime_nsec() {
            writer.u64(mtime);
        }
        if let Some(xattrs) = self.user_xattr_map() {
            writer.u32(u32::try_from(xattrs.len()).unwrap_or(u32::MAX));
            for (name, value) in xattrs.iter() {
                writer.bytes(name.as_bytes());
                writer.bytes(value);
            }
        }
        if self.flags() != FlagStates::default() {
            writer.flags(&self.flags(), InodeFlags::bits);
        }
        if !self.own_filled_in().is_empty() {
            writer.u32(self.own_filled_in().bits());
        }
    }

    /// Reads the inode attributes back.
    pub(crate) fn unpack(reader: &mut PackedReader<'_>) -> io::Result<InodeAttributes> {
        let mask = reader.mask(InodeAttributes::KNOWN)?;
        let mode = reader.optional(mask, InodeAttributes::HAS_MODE, PackedReader::u16)?;
        let mode = mode
            .map(|mode| Mode::new(u32::from(mode)))
            .transpose()
            .map_err(|_| damaged())?;
        let uid = reader.optional(mask, InodeAttributes::HAS_UID, PackedReader::u32)?;
        let gid = reader.optional(mask, InodeAttributes::HAS_GID, PackedReader::u32)?;
        let user_name = reader.optional(mask, InodeAttributes::HAS_USER_NAME, PackedReader::string)?;
        let group_name = reader.optional(mask, InodeAttributes::HAS_GROUP_NAME, PackedReader::string)?;
        let mtime_nsec = reader.optional(mask, InodeAttributes::HAS_MTIME, PackedReader::u64)?;
        let user_xattrs = reader.optional(mask, InodeAttributes::HAS_XATTRS, |reader| {
            let mut xattrs = BTreeMap::new();
            for _ in 0..reader.u32()? {
                // The attributes are written in the order of their names,
                // each name once.
                let (name, value) = (reader.string()?, reader.bytes()?.to_vec());
                if xattrs.last_key_value().is_some_and(|(last, _)| *last >= name) {
                    return Err(damaged());
                }
                xattrs.insert(name, value);
            }
            Ok(xattrs)
        })?;
        let read_only = match (
            mask & InodeAttributes::HAS_READ_ONLY != 0,
            mask & InodeAttributes::READ_ONLY_IS_SET != 0,
        ) {
            (true, set) => Some(set),
            (false, false) => None,
            (false, true) => return Err(damaged()),
        };
        let flags = reader.optional(mask, InodeAttributes::HAS_FLAGS, |reader| {
            reader.flags(InodeFlags::from_bits)
        })?;
        let filled_in = reader.optional(mask, InodeAttributes::HAS_FILLED_IN, PackedReader::u32)?;
        if flags == Some(FlagStates::default()) || filled_in == Some(0) {
            return Err(damaged());
        }
        let mut inode = InodeAttributes::default();
        inode.set_mode(mode);
        inode.set_uid(uid);
        inode.set_gid(gid);
        inode.set_user_name(user_name);
        inode.set_group_name(group_name);
        inode.set_mtime_nsec(mtime_nsec);
        inode.set_user_xattrs(user_xattrs);
        inode.set_read_only(read_only);
        inode.set_flags(flags.unwrap_or_default());
        // What a reader filled in comes last: a setter takes the mark of
        // its field away.
        inode.set_own_filled_in(FilledIn::from_bits(filled_in.unwrap_or_default()));
        Ok(inode)
    }
}

impl FileSystemIdentity {
    const HAS_UUID: u16 = 1 << 0;
    const HAS_LABEL: u16 = 1 << 1;
    const HAS_FAT_SERIAL: u16 = 1 << 2;
    /// The label is one a reader filled in.
    const LABEL_IS_FILLED_IN: u16 = 1 << 3;
    const KNOWN: u16 = (1 << 4) - 1;

    /// Writes the identity of a file system, which the root of a tree
    /// has.
    pub(crate) fn pack(&self, writer: &mut PackedWriter<'_>) {
        writer.u16(PackedWriter::mask([
            (self.uuid.is_some(), FileSystemIdentity::HAS_UUID),
            (self.label.is_some(), FileSystemIdentity::HAS_LABEL),
            (self.fat_serial.is_some(), FileSystemIdentity::HAS_FAT_SERIAL),
            (
                self.filled_in.contains(Field::FsLabel),
                FileSystemIdentity::LABEL_IS_FILLED_IN,
            ),
        ]));
        if let Some(uuid) = &self.uuid {
            writer.raw(uuid.as_bytes());
        }
        if let Some(label) = &self.label {
            writer.bytes(label.as_bytes());
        }
        if let Some(serial) = self.fat_serial {
            writer.u32(serial.get());
        }
    }

    /// Reads the identity of a file system back.
    pub(crate) fn unpack(reader: &mut PackedReader<'_>) -> io::Result<FileSystemIdentity> {
        let mask = reader.mask(FileSystemIdentity::KNOWN)?;
        // A label that was filled in is there.
        let mut filled_in = FilledIn::default();
        if mask & FileSystemIdentity::LABEL_IS_FILLED_IN != 0 {
            if mask & FileSystemIdentity::HAS_LABEL == 0 {
                return Err(damaged());
            }
            filled_in.insert(Field::FsLabel);
        }
        Ok(FileSystemIdentity {
            uuid: reader.optional(mask, FileSystemIdentity::HAS_UUID, |reader| {
                reader.array().map(Uuid::new)
            })?,
            label: reader.optional(mask, FileSystemIdentity::HAS_LABEL, PackedReader::string)?,
            fat_serial: reader.optional(mask, FileSystemIdentity::HAS_FAT_SERIAL, |reader| {
                reader.u32().map(FatSerial::new)
            })?,
            filled_in,
        })
    }
}

impl FileObject {
    const HAS_SIZE: u16 = 1 << 0;
    const HAS_SHA256: u16 = 1 << 1;
    const HAS_INODE_TOKEN: u16 = 1 << 2;
    const HAS_MAJOR: u16 = 1 << 3;
    const HAS_MINOR: u16 = 1 << 4;
    const HAS_GPT: u16 = 1 << 5;
    const HAS_CONTENTS: u16 = 1 << 6;
    const HAS_DOS_FLAGS: u16 = 1 << 7;
    const HAS_VALIDITY_WINDOW: u16 = 1 << 8;
    const HAS_FILLED_IN: u16 = 1 << 9;
    const HAS_EXTENSIONS: u16 = 1 << 10;
    const KNOWN: u16 = (1 << 11) - 1;

    /// Writes everything the object says but its name, which is what it
    /// is sorted by and is kept in front of this. What most objects do not
    /// have takes no room.
    ///
    /// An object with more contents objects than a manifest may have does
    /// not come back from what this writes. No writer takes it, and
    /// whoever keeps objects refuses it before.
    pub(crate) fn pack(&self, writer: &mut PackedWriter<'_>) {
        self.inode_type().pack(writer);
        writer.u16(PackedWriter::mask([
            (self.size().is_some(), FileObject::HAS_SIZE),
            (self.sha256().is_some(), FileObject::HAS_SHA256),
            (self.inode_token().is_some(), FileObject::HAS_INODE_TOKEN),
            (self.major().is_some(), FileObject::HAS_MAJOR),
            (self.minor().is_some(), FileObject::HAS_MINOR),
            (self.gpt().is_some(), FileObject::HAS_GPT),
            (!self.contents().is_empty(), FileObject::HAS_CONTENTS),
            (self.dos_flags() != FlagStates::default(), FileObject::HAS_DOS_FLAGS),
            (
                self.validity_window() != ValidityWindow::default(),
                FileObject::HAS_VALIDITY_WINDOW,
            ),
            (!self.own_filled_in().is_empty(), FileObject::HAS_FILLED_IN),
            (!self.extension_fields().is_empty(), FileObject::HAS_EXTENSIONS),
        ]));
        if let Some(size) = self.size() {
            writer.u64(size);
        }
        if let Some(sha256) = self.sha256() {
            writer.raw(sha256.as_bytes());
        }
        if let Some(token) = self.inode_token() {
            writer.u64(token.get());
        }
        for number in [self.major(), self.minor()].into_iter().flatten() {
            writer.u64(number);
        }
        if let Some(gpt) = self.gpt() {
            gpt.pack(writer);
        }
        if !self.contents().is_empty() {
            writer.u32(u32::try_from(self.contents().len()).unwrap_or(u32::MAX));
            for contents in self.contents() {
                contents.pack(writer);
            }
        }
        if self.dos_flags() != FlagStates::default() {
            writer.flags(&self.dos_flags(), DosFlags::bits);
        }
        if self.validity_window() != ValidityWindow::default() {
            self.validity_window().pack(writer);
        }
        if !self.own_filled_in().is_empty() {
            writer.u32(self.own_filled_in().bits());
        }
        self.inode().pack(writer);
        if !self.extension_fields().is_empty() {
            writer.extensions(self.extensions());
        }
    }

    /// Reads the object with the name `name` back, from all of `reader`.
    pub(crate) fn unpack(name: NameBuf, reader: &mut PackedReader<'_>) -> io::Result<FileObject> {
        let inode_type = InodeType::unpack(reader)?;
        let mask = reader.mask(FileObject::KNOWN)?;
        let size = reader.optional(mask, FileObject::HAS_SIZE, PackedReader::u64)?;
        let sha256 = reader.optional(mask, FileObject::HAS_SHA256, |reader| reader.array().map(Sha256::from))?;
        let inode_token = reader.optional(mask, FileObject::HAS_INODE_TOKEN, |reader| {
            NonZeroU64::new(reader.u64()?).ok_or_else(damaged)
        })?;
        let major = reader.optional(mask, FileObject::HAS_MAJOR, PackedReader::u64)?;
        let minor = reader.optional(mask, FileObject::HAS_MINOR, PackedReader::u64)?;
        let gpt = reader.optional(mask, FileObject::HAS_GPT, GptPartition::unpack)?;
        let contents = reader.optional(mask, FileObject::HAS_CONTENTS, |reader| {
            // A contents object is much larger in memory than its bytes
            // are, and no object that was kept has more of them than
            // this.
            let count = usize::try_from(reader.u32()?).map_err(|_| damaged())?;
            if count > MAX_CONTENTS {
                return Err(damaged());
            }
            let mut contents = Vec::with_capacity(count);
            for _ in 0..count {
                contents.push(ContentsObject::unpack(reader)?);
            }
            Ok(contents)
        })?;
        let dos_flags = reader.optional(mask, FileObject::HAS_DOS_FLAGS, |reader| {
            reader.flags(DosFlags::from_bits)
        })?;
        let window = reader.optional(mask, FileObject::HAS_VALIDITY_WINDOW, ValidityWindow::unpack)?;
        let filled_in = reader.optional(mask, FileObject::HAS_FILLED_IN, PackedReader::u32)?;
        // What is there says something: nothing is written that an
        // object without it would not say as well.
        if contents.as_ref().is_some_and(Vec::is_empty)
            || dos_flags == Some(FlagStates::default())
            || window == Some(ValidityWindow::default())
            || filled_in == Some(0)
        {
            return Err(damaged());
        }
        let mut object = FileObject::new(name);
        object.set_inode_type(inode_type);
        object.set_size(size);
        object.set_sha256(sha256);
        object.put_contents(contents.unwrap_or_default());
        object.set_inode_token(inode_token);
        object.set_major(major);
        object.set_minor(minor);
        object.set_gpt(gpt);
        object.set_dos_flags(dos_flags.unwrap_or_default());
        *object.inode_mut() = InodeAttributes::unpack(reader)?;
        if mask & FileObject::HAS_EXTENSIONS != 0 {
            object.put_extensions(reader.extensions()?);
        }
        object.set_validity_window(window.unwrap_or_default());
        // What a reader filled in comes last: a setter takes the mark of
        // its field away.
        object.set_own_filled_in(FilledIn::from_bits(filled_in.unwrap_or_default()));
        if !reader.is_empty() {
            return Err(damaged());
        }
        Ok(object)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sort::MAX_BODY_SIZE;
    use crate::testing::{everything, full_of_extension_fields, name, path, record};
    use crate::MAX_RECORD_SIZE;

    /// The extension field `name` with the value of the text `text`.
    fn field(name: &str, text: &str) -> (ExtensionName, ExtensionValue) {
        (ExtensionName::new(name).unwrap(), ExtensionValue::parse(text).unwrap())
    }

    /// The bytes of `object`.
    fn bytes(object: &FileObject) -> Vec<u8> {
        let mut bytes = Vec::new();
        let mut writer = PackedWriter::new(&mut bytes, usize::MAX);
        object.pack(&mut writer);
        assert!(!writer.is_cut());
        bytes
    }

    /// The object of the bytes `bytes`, named as `object` is.
    fn read(object: &FileObject, bytes: &[u8]) -> io::Result<FileObject> {
        FileObject::unpack(object.name().to_owned(), &mut PackedReader(bytes))
    }

    /// Objects that differ from one another in one thing each, from one
    /// that says nothing to one that says everything.
    fn objects() -> Vec<FileObject> {
        let mut objects = vec![FileObject::new(name("plain")), everything()];
        type Change = fn(&mut FileObject);
        // Values of extension fields that no change of a bit makes another
        // value equal to them, as one of the case of a letter in an escape
        // or in an exponent would.
        let changes: [Change; 36] = [
            |o| o.set_inode_type(InodeType::Socket),
            |o| o.set_size(Some(0)),
            |o| o.set_size(Some(u64::MAX)),
            |o| o.set_sha256(Some(Sha256::EMPTY)),
            |o| o.set_inode_token(NonZeroU64::new(1)),
            |o| o.set_inode_token(Some(NonZeroU64::MAX)),
            |o| o.set_major(Some(0)),
            |o| o.set_minor(Some(0)),
            |o| o.gpt_or_insert_default().uuid = Some(Uuid::new([0; Uuid::SIZE])),
            |o| o.gpt_or_insert_default().flag_no_auto = Some(false),
            |o| o.gpt_or_insert_default().flag_grow_file_system = Some(true),
            |o| o.gpt_or_insert_default().label = Some(String::new()),
            |o| o.put_contents(vec![ContentsObject::default()]),
            |o| o.put_contents(vec![ContentsObject::new(ContentsLocation::Literal(Vec::new()))]),
            |o| o.put_contents(vec![ContentsObject::new(ContentsLocation::Url(String::new()))]),
            |o| o.put_contents(vec![ContentsObject::new(ContentsLocation::File(path("f")))]),
            |o| {
                o.put_contents(vec![ContentsObject::new(ContentsLocation::File(path(
                    "Uapi16Manifest.d/f",
                )))])
            },
            |o| o.set_flag_hidden(Some(false)),
            |o| o.set_flag_hidden(Some(true)),
            |o| o.inode_mut().set_flag_no_dump(Some(false)),
            |o| {
                let mut flags = o.inode().flags();
                flags.fill_in(crate::Features::FLAG_NO_COW, InodeType::Regular);
                o.inode_mut().set_flags(flags);
            },
            |o| o.inode_mut().set_mode(Some(Mode::from_bits_truncate(0))),
            |o| o.inode_mut().set_uid(Some(0)),
            |o| o.inode_mut().set_gid(Some(0)),
            |o| o.inode_mut().set_user_name(Some("".into())),
            |o| o.inode_mut().set_group_name(Some("".into())),
            |o| o.inode_mut().set_mtime_nsec(Some(0)),
            |o| o.inode_mut().set_user_xattrs(Some(BTreeMap::new())),
            |o| o.inode_mut().set_read_only(Some(false)),
            |o| o.fill_in(crate::Features::READ_ONLY | crate::Features::USER_XATTR),
            |o| o.fill_in(crate::Features::GPT_FLAGS | crate::Features::GPT_FLAG_GROW_FILE_SYSTEM),
            |o| o.validity_window_mut().valid_until_usec = Some(0),
            |o| {
                let mut marks = o.own_filled_in();
                marks.insert(Field::Size);
                o.set_own_filled_in(marks);
            },
            |o| o.set_extensions([field("xA", "[1]")].into()),
            |o| o.set_extensions([field("xA", r#""a""#), field("xZz", "{}")].into()),
            |o| {
                let mut contents = ContentsObject::default();
                contents.set_extensions([field("xB", "true")].into());
                o.put_contents(vec![contents]);
            },
        ];
        for change in changes {
            let mut object = FileObject::new(name("plain"));
            change(&mut object);
            objects.push(object);
        }
        let mut revoked = FileObject::new(name("plain"));
        revoked.validity_window_mut().validity = Validity::Revoked;
        revoked.validity_window_mut().valid_since_usec = 1;
        objects.push(revoked);
        objects
    }

    /// An object comes back from its bytes as it went in, with what a
    /// reader filled in, and no two objects that differ have the same
    /// bytes.
    #[test]
    fn objects_come_back() {
        let objects = objects();
        let all: Vec<Vec<u8>> = objects.iter().map(bytes).collect();
        for (index, (object, bytes)) in objects.iter().zip(&all).enumerate() {
            assert_eq!(read(object, bytes).unwrap(), *object, "{}", index);
            assert!(!all[..index].contains(bytes), "{}", index);
        }
        // The name is not in the bytes: it is what an object is sorted by.
        let mut renamed = everything();
        renamed.set_name(name("other"));
        assert_eq!(bytes(&renamed), bytes(&everything()));
        // An object that says nothing takes a few bytes.
        assert_eq!(bytes(&FileObject::new(name("plain"))).len(), 5);
        // As many contents objects as a manifest may have come back, and
        // more do not.
        let mut many = FileObject::new(name("plain"));
        many.put_contents(vec![ContentsObject::default(); MAX_CONTENTS]);
        assert!(read(&many, &bytes(&many)).unwrap() == many);
        many.put_contents(vec![ContentsObject::default(); MAX_CONTENTS + 1]);
        let more = read(&many, &bytes(&many)).unwrap_err();
        assert_eq!(more.kind(), io::ErrorKind::InvalidData);
    }

    /// A writer stops at its limit: what does not fit is left out with
    /// everything behind it, and the writer says so.
    #[test]
    fn writes_up_to_a_limit() {
        let object = everything();
        let whole = bytes(&object);
        for limit in [0, 1, 4, whole.len() / 2, whole.len() - 1] {
            let mut bytes = Vec::new();
            let mut writer = PackedWriter::new(&mut bytes, limit);
            object.pack(&mut writer);
            assert!(writer.is_cut(), "{}", limit);
            assert!(bytes.len() <= limit && whole.starts_with(&bytes), "{}", limit);
        }
        for limit in [whole.len(), whole.len() + 1] {
            let mut bytes = Vec::new();
            let mut writer = PackedWriter::new(&mut bytes, limit);
            object.pack(&mut writer);
            assert!(!writer.is_cut() && bytes == whole, "{}", limit);
        }
        // Something small still fits behind something that did not, and
        // is left out all the same.
        let mut bytes = Vec::new();
        let mut writer = PackedWriter::new(&mut bytes, 4);
        writer.u16(1);
        writer.u32(2);
        writer.u8(3);
        assert!(writer.is_cut());
        assert_eq!(bytes, [1, 0]);
        // Bytes that are longer than the limit to begin with take nothing.
        let mut bytes = vec![0; 8];
        let mut writer = PackedWriter::new(&mut bytes, 4);
        writer.u8(1);
        assert!(writer.is_cut());
        assert_eq!(bytes.len(), 8);
    }

    /// Bytes that are cut short, that go on after the object or that were
    /// changed never come back as the object, and never as a panic: they
    /// are another object or an error.
    #[test]
    fn changed_bytes_are_refused() {
        for object in objects() {
            let bytes = bytes(&object);
            for len in 0..bytes.len() {
                assert!(read(&object, &bytes[..len]).is_err(), "{:?} cut to {}", object, len);
            }
            let mut longer = bytes.clone();
            longer.push(0);
            assert_eq!(read(&object, &longer).unwrap_err().kind(), io::ErrorKind::InvalidData);
            for at in 0..bytes.len() {
                for bit in 0..8 {
                    let mut changed = bytes.clone();
                    changed[at] ^= 1 << bit;
                    if let Ok(read) = read(&object, &changed) {
                        assert_ne!(read, object, "{} bit {}", at, bit);
                    }
                }
            }
        }
    }

    /// The identity of a file system comes back as it went in.
    #[test]
    fn identities_come_back() {
        let identities = [
            FileSystemIdentity::default(),
            FileSystemIdentity {
                uuid: Some(Uuid::new([7; Uuid::SIZE])),
                label: Some("ESP".into()),
                fat_serial: Some(FatSerial::new(0x1234_abcd)),
                ..FileSystemIdentity::default()
            },
            // A label that a reader filled in stays one.
            FileSystemIdentity {
                uuid: None,
                label: Some(String::new()),
                fat_serial: Some(FatSerial::new(0)),
                filled_in: {
                    let mut marks = FilledIn::default();
                    marks.insert(Field::FsLabel);
                    marks
                },
            },
        ];
        for identity in &identities {
            let mut bytes = Vec::new();
            identity.pack(&mut PackedWriter::new(&mut bytes, usize::MAX));
            let mut reader = PackedReader(&bytes);
            assert_eq!(FileSystemIdentity::unpack(&mut reader).unwrap(), *identity);
            assert!(reader.is_empty());
            for len in 0..bytes.len() {
                assert!(FileSystemIdentity::unpack(&mut PackedReader(&bytes[..len])).is_err());
            }
        }
    }

    /// The text of a value of an extension field comes back as it went in,
    /// on a file object and on a contents object.
    #[test]
    fn extension_fields_come_back() {
        let texts = [r#"{"b":1.0,"a":"\u00e9\/","n":null}"#, "1E0", "[null,-0]"];
        let mut object = FileObject::new(name("plain"));
        object.set_extensions(
            ["xA", "xB", "xC"]
                .into_iter()
                .zip(texts)
                .map(|(n, t)| field(n, t))
                .collect(),
        );
        let mut contents = ContentsObject::new(ContentsLocation::Url("https://example.com/x".into()));
        contents.set_extensions([field("xD", texts[0])].into());
        object.put_contents(vec![contents]);
        let back = read(&object, &bytes(&object)).unwrap();
        assert_eq!(back, object);
        let read_texts: Vec<&str> = back.extensions().map(|(_, value)| value.as_str()).collect();
        assert_eq!(read_texts, texts);
        assert_eq!(back.contents()[0].extension_value("xD").unwrap().as_str(), texts[0]);
    }

    /// A record full of the shortest extension fields that a record may
    /// hold fits into the body of a record of the sort, though each takes
    /// 8 bytes there for the lengths of its name and of its value where the
    /// record takes 4 for its quotes, its colon and its comma.
    #[test]
    fn a_record_full_of_extension_fields() {
        let object = full_of_extension_fields("a");
        let written = sequence_size(&record(&object));
        assert!(
            written <= MAX_RECORD_SIZE && written > MAX_RECORD_SIZE - 16,
            "{}",
            written
        );
        let mut bytes = Vec::new();
        let mut writer = PackedWriter::new(&mut bytes, MAX_BODY_SIZE);
        object.pack(&mut writer);
        assert!(!writer.is_cut());
        assert!(bytes.len() > written * 13 / 10, "{} {}", bytes.len(), written);
        assert!(read(&object, &bytes).unwrap() == object);
    }

    /// How long the record `text` is with its separator and its newline.
    fn sequence_size(text: &str) -> usize {
        text.len() + 2
    }
}
