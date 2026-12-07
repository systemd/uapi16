// SPDX-License-Identifier: LGPL-2.1-or-later
//! The hard links of the files that are added to a manifest: which names
//! are names of one inode, whether they show the same file, and the
//! `inodeToken` each inode gets.
//!
//! The names of an inode can come far apart, and a tree can have as many
//! inodes with several names as it has files. So what is kept for each of
//! them, a group, is kept in a hash table that moves to the scratch file
//! once it has outgrown a few megabytes. From then on memory holds a fixed
//! number of its pages and no more, however large the tree is.
//!
//! The table is made of pages of 4 KiB, each with room for a fixed number
//! of groups. A group goes into the page its key belongs into, and into the
//! next page that has room if that one is full, which is then marked as
//! having overflowed. A lookup goes on to the next page only from a page
//! with that mark. Nothing is ever removed, so there is nothing to mark as
//! removed. The last page passes groups on to pages behind it, which no key
//! belongs into yet, and not back to the first one. So a group is always in
//! the page its key belongs into or in one behind it.
//!
//! The table grows a page at a time, by linear hashing. Its level is a
//! number of pages, a power of two. A key belongs into the page that the
//! hash of the key gives modulo twice the level, or modulo the level where
//! the first is a page that is not split yet. Once one more group would
//! take three quarters of the room of the level, a round begins, which
//! splits the pages of the level one after the other. A page is split into
//! itself and the page that is as far behind it as the level, and each of
//! its groups goes to the one of the two its hash gives modulo twice the
//! level. That page is new, or one of the pages behind the last one that
//! groups were passed on to. Once all of them are split, the level is twice
//! what it was and the round is over. Every group that comes while a round
//! goes on splits two pages before it goes in. So a round is over after
//! half as many groups as the level has pages, and no group waits for more
//! than two splits. The pages that are not split yet stay a little over
//! three quarters full at most, which keeps the runs of full pages short.
//!
//! A split takes every group out of the page it splits and out of the
//! pages behind it that groups pass, up to the first page from it on
//! without a mark, and places them all again. The pages before it stay as
//! they are. The split changes the page of no key but some of those whose
//! page is the one it splits, and a group only ever goes forward from its
//! page, so the groups before that page are those that would be there
//! without the split, and so are their marks. A group of a page before it
//! that went on into the pages taken out goes back into them, since the
//! pages it passes are as full as they were. So every mark stays as it
//! would be in a table built from scratch: a page is marked only where a
//! group passes it, and only a full page is.
//!
//! Lookups and tokens work between any two splits, so a round that goes on
//! when no more names come is never finished. A split, and a group that
//! goes past the page its key belongs into, change several pages at once.
//! They read every page they change first, then write the pages that are
//! new to the table, and only then change the others, which can't fail. So
//! one that fails leaves the table as it was, and the splits before it stay.
//! A page behind the pages the table holds is empty, and is never read.
//!
//! On disk the pages go through a small cache, each page in the one place of
//! the cache its number gives it. The number of places is prime, so the two
//! pages of a split, which are a power of two apart, never push each other
//! out. A page that a change of several pages changed, and whose place holds
//! another page that changed, waits beside the cache until the next such
//! change writes it out.
//!
//! A table on disk keeps its pages in blocks of the scratch file, see
//! [`Scratch::take_block`], one behind the other: a page has its place
//! among the bytes of the blocks of the pages, and a page that crosses the
//! end of a block goes on in the next one. The pages are never copied, and
//! take the blocks they need as splits add them. The first names of the
//! groups are in other blocks of their own, and a name can cross the end
//! of a block as well. A move to disk that fails gives back the blocks it
//! took, and a table that is given up gives back all of its blocks.
//!
//! A group is kept until the manifest is complete, also once as many of
//! its names came as its inode has. That costs room: the table grows by a
//! few hundred bytes for every inode with several names. Giving the room
//! back would split an inode into two groups with two tokens whenever the
//! number of its names is wrong or changes while a tree is read, as with a
//! rename into a directory that is still to come or with a file system that
//! makes the number up. The specification gives one inode one token.

use std::collections::hash_map::RandomState;
use std::collections::BTreeMap;
use std::hash::BuildHasher;
use std::io;
use std::mem;
use std::num::NonZeroU64;

use rustix::fs::FileType;

use crate::digest::Sha256Context;
use crate::error::{Error, ErrorKind, Field};
use crate::object::{FileObject, FlagSet, InodeFlags};
use crate::scratch::{Block, Scratch};
use crate::tree::{DeviceNumber, Failure, Identity, MountId, Status, Timestamp, TreeSubject};
use crate::{Mode, Name, NameBuf, Sha256};

/// The size of a page of the table.
const PAGE_SIZE: usize = 4096;
/// The size of what a page starts with: how many groups it holds, in two
/// bytes, and its marks, in two more. The rest is zero.
const HEADER_SIZE: usize = 8;
/// The mark of a page that was full when a group came that belongs into
/// it, so that the group is in a page behind it.
const OVERFLOWED: u16 = 1;
/// The size of the key of a group.
const KEY_SIZE: usize = 40;
/// The size of what statx() says of a file, see [`Seen`].
const SEEN_SIZE: usize = 52;
/// The size of what is kept of the file a group is of, see [`Likeness`]:
/// what is there, what statx() says of the file, the hash of its data and
/// the hash of the fields of its file object.
const LIKENESS_SIZE: usize = 1 + SEEN_SIZE + 2 * Sha256::SIZE;
/// The size of a group in a page: its key, its token, where its first
/// name is and how long, and what is kept of its file, padded to a
/// multiple of eight.
const SLOT_SIZE: usize = 176;
/// How many groups a page has room for.
const SLOTS: usize = (PAGE_SIZE - HEADER_SIZE) / SLOT_SIZE;
/// Where a group has its token in its slot, right behind its key.
const TOKEN_AT: usize = KEY_SIZE;
/// What the token of a group is before it has one.
const NO_TOKEN: u64 = 0;

/// How large the table and the first names of its groups get, with the
/// pages a round adds, before they move to the scratch file.
const MEMORY_LIMIT: usize = 8 * 1024 * 1024;
/// How many pages the table starts with: a power of two.
const FIRST_PAGES: u64 = 16;
/// How many pages of a table on disk are kept in memory: a prime.
const CACHED_PAGES: usize = 251;
/// How many pages every group that comes while a round goes on splits
/// before it goes in.
const PACE: u64 = 2;
/// How many pages a split, or a group that goes past the page its key
/// belongs into, reads and changes at most. With keys whose hashes are
/// random they take a few, and more than a dozen is rare.
const MOST_CHANGED_PAGES: usize = 64;
/// How many bytes of names are gathered before they are written out.
const NAMES_BUFFER_SIZE: usize = 64 * 1024;
/// What a page costs that the table reads from the scratch file or writes
/// to it, in bytes of a budget: as many as the page has. A token costs
/// whoever asks for it the pages it takes, and a split costs the pages it
/// takes and a page at least. So a step that asks a table on disk for
/// tokens reads and writes about what its budget says, as a step does that
/// asks for none.
const PAGE_COST: u64 = PAGE_SIZE as u64;

/// An error for a scratch file that does not hold what was written to it.
fn damaged() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "a scratch file of the hard links was changed",
    )
}

/// An error for a run of full pages that is longer than one change of the
/// table can take, which keys whose hashes are random do not make.
fn too_full() -> io::Error {
    io::Error::other("the table of hard links has too many full pages in a row")
}

/// Writes the parts of a group one behind the other.
struct SlotWriter<'a> {
    bytes: &'a mut [u8],
    at: usize,
}

impl SlotWriter<'_> {
    fn raw(&mut self, bytes: &[u8]) {
        self.bytes[self.at..self.at + bytes.len()].copy_from_slice(bytes);
        self.at += bytes.len();
    }

    fn u8(&mut self, value: u8) {
        self.raw(&[value]);
    }

    fn u16(&mut self, value: u16) {
        self.raw(&value.to_le_bytes());
    }

    fn u32(&mut self, value: u32) {
        self.raw(&value.to_le_bytes());
    }

    fn u64(&mut self, value: u64) {
        self.raw(&value.to_le_bytes());
    }

    fn i64(&mut self, value: i64) {
        self.raw(&value.to_le_bytes());
    }
}

/// Reads the parts of a group one behind the other. What is read comes
/// from a scratch file, so nothing about it is taken for granted.
struct SlotReader<'a> {
    bytes: &'a [u8],
}

impl SlotReader<'_> {
    fn array<const SIZE: usize>(&mut self) -> io::Result<[u8; SIZE]> {
        let (array, rest) = self.bytes.split_first_chunk().ok_or_else(damaged)?;
        self.bytes = rest;
        Ok(*array)
    }

    fn u8(&mut self) -> io::Result<u8> {
        Ok(u8::from_le_bytes(self.array()?))
    }

    fn u16(&mut self) -> io::Result<u16> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    fn u32(&mut self) -> io::Result<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn u64(&mut self) -> io::Result<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    fn i64(&mut self) -> io::Result<i64> {
        Ok(i64::from_le_bytes(self.array()?))
    }
}

/// What tells the groups of hard links apart.
///
/// The names of the files of a tree are in one group if they are names of
/// one inode reached through one mount. The file objects a caller hands in
/// are in one group if they have the same `inodeToken`, and they never
/// share a group with the files of a tree: the tokens of a caller are
/// numbers of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(test, derive(Hash))]
pub(crate) enum GroupKey {
    /// A file of a tree.
    Walked(Identity),
    /// A file object of a caller, with its `inodeToken`.
    Given(NonZeroU64),
}

impl GroupKey {
    /// A file of a tree whose mount ID no other mount ever gets.
    const WALKED_UNIQUE: u8 = 1;
    /// A file of a tree whose mount ID is the one of /proc/self/mountinfo.
    const WALKED_REUSABLE: u8 = 2;
    /// A file object of a caller.
    const GIVEN: u8 = 3;

    /// The key as the table has it: what kind of key it is, whether a
    /// file is in a subvolume, and the numbers. No key starts with a zero,
    /// which is how an empty slot starts.
    pub(crate) fn pack(&self) -> [u8; KEY_SIZE] {
        let mut key = [0; KEY_SIZE];
        let mut writer = SlotWriter { bytes: &mut key, at: 0 };
        match self {
            GroupKey::Walked(identity) => {
                let (kind, mount) = match identity.mount {
                    MountId::Unique(mount) => (GroupKey::WALKED_UNIQUE, mount),
                    MountId::Reusable(mount) => (GroupKey::WALKED_REUSABLE, mount),
                };
                writer.u8(kind);
                writer.u8(u8::from(identity.subvolume.is_some()));
                writer.raw(&[0; 6]);
                writer.u64(mount);
                writer.u32(identity.device.major);
                writer.u32(identity.device.minor);
                writer.u64(identity.inode);
                writer.u64(identity.subvolume.unwrap_or_default());
            }
            GroupKey::Given(token) => {
                writer.u8(GroupKey::GIVEN);
                writer.raw(&[0; 7]);
                writer.u64(token.get());
            }
        }
        key
    }

    /// The key `key` is the form of in the table.
    pub(crate) fn unpack(key: &[u8; KEY_SIZE]) -> io::Result<GroupKey> {
        let mut reader = SlotReader { bytes: key };
        let (kind, in_subvolume) = (reader.u8()?, reader.u8()?);
        let _: [u8; 6] = reader.array()?;
        let number = reader.u64()?;
        let mount = match kind {
            GroupKey::WALKED_UNIQUE => MountId::Unique(number),
            GroupKey::WALKED_REUSABLE => MountId::Reusable(number),
            GroupKey::GIVEN => return NonZeroU64::new(number).map(GroupKey::Given).ok_or_else(damaged),
            _ => return Err(damaged()),
        };
        let device = DeviceNumber {
            major: reader.u32()?,
            minor: reader.u32()?,
        };
        let (inode, subvolume) = (reader.u64()?, reader.u64()?);
        let subvolume = match in_subvolume {
            0 => None,
            1 => Some(subvolume),
            _ => return Err(damaged()),
        };
        Ok(GroupKey::Walked(Identity {
            mount,
            device,
            inode,
            subvolume,
        }))
    }
}

/// What statx() says of a file that all of its names have to agree in: its
/// type, its mode, its owner, the device it stands for, its size, its
/// modification time and its birth time. The change time is not among
/// them: making or removing another name of the file moves it.
#[derive(Clone, Copy, Debug)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) struct Seen {
    file_type: FileType,
    mode: Mode,
    uid: u32,
    gid: u32,
    rdev: DeviceNumber,
    size: u64,
    mtime: Timestamp,
    btime: Option<Timestamp>,
}

impl Seen {
    /// The birth time of the file is there.
    const HAS_BTIME: u8 = 1 << 0;
    /// The types of files, each with the number it has in the bytes.
    const FILE_TYPES: [(FileType, u8); 8] = [
        (FileType::Unknown, 0),
        (FileType::RegularFile, 1),
        (FileType::Directory, 2),
        (FileType::Symlink, 3),
        (FileType::Fifo, 4),
        (FileType::CharacterDevice, 5),
        (FileType::BlockDevice, 6),
        (FileType::Socket, 7),
    ];
    /// A time that is not there, in the bytes.
    const NO_TIME: Timestamp = Timestamp {
        seconds: 0,
        nanoseconds: 0,
    };

    /// What the status `status` says of its file that all names of the
    /// file have to agree in.
    pub(crate) fn from_status(status: &Status) -> Seen {
        Seen {
            file_type: status.file_type,
            mode: status.mode,
            uid: status.uid,
            gid: status.gid,
            rdev: status.rdev,
            size: status.size,
            mtime: status.mtime,
            btime: status.btime,
        }
    }

    /// Whether this and `other` can be of one file. The birth time only
    /// counts where both have one.
    pub(crate) fn same_file(&self, other: &Seen) -> bool {
        let btime = match (self.btime, other.btime) {
            (Some(one), Some(another)) => one == another,
            _ => true,
        };
        btime
            && (self.file_type, self.mode, self.uid, self.gid) == (other.file_type, other.mode, other.uid, other.gid)
            && (self.rdev, self.size, self.mtime) == (other.rdev, other.size, other.mtime)
    }

    /// Writes this into `bytes`, as a slot of the table has it.
    fn pack(&self, bytes: &mut [u8; SEEN_SIZE]) {
        let file_type = Seen::FILE_TYPES
            .iter()
            .find(|(file_type, _)| *file_type == self.file_type)
            .map_or(0, |&(_, number)| number);
        let btime = self.btime.unwrap_or(Seen::NO_TIME);
        let mut writer = SlotWriter { bytes, at: 0 };
        writer.u8(if self.btime.is_some() { Seen::HAS_BTIME } else { 0 });
        writer.u8(file_type);
        // A mode has twelve bits.
        writer.u16(self.mode.bits() as u16);
        writer.u32(self.uid);
        writer.u32(self.gid);
        writer.u32(self.rdev.major);
        writer.u32(self.rdev.minor);
        writer.u64(self.size);
        writer.i64(self.mtime.seconds);
        writer.u32(self.mtime.nanoseconds);
        writer.i64(btime.seconds);
        writer.u32(btime.nanoseconds);
        debug_assert_eq!(writer.at, SEEN_SIZE);
    }

    /// What `bytes` holds, which [`Seen::pack`] wrote.
    fn unpack(bytes: &[u8; SEEN_SIZE]) -> io::Result<Seen> {
        let mut reader = SlotReader { bytes };
        let (marks, file_type) = (reader.u8()?, reader.u8()?);
        if marks & !Seen::HAS_BTIME != 0 {
            return Err(damaged());
        }
        let file_type = Seen::FILE_TYPES
            .iter()
            .find(|(_, number)| *number == file_type)
            .map(|&(file_type, _)| file_type)
            .ok_or_else(damaged)?;
        let mode = Mode::new(u32::from(reader.u16()?)).map_err(|_| damaged())?;
        let (uid, gid) = (reader.u32()?, reader.u32()?);
        let rdev = DeviceNumber {
            major: reader.u32()?,
            minor: reader.u32()?,
        };
        let size = reader.u64()?;
        let mtime = Timestamp {
            seconds: reader.i64()?,
            nanoseconds: reader.u32()?,
        };
        let btime = Timestamp {
            seconds: reader.i64()?,
            nanoseconds: reader.u32()?,
        };
        let btime = match (marks & Seen::HAS_BTIME != 0, btime) {
            (true, btime) => Some(btime),
            (false, Seen::NO_TIME) => None,
            (false, _) => return Err(damaged()),
        };
        Ok(Seen {
            file_type,
            mode,
            uid,
            gid,
            rdev,
            size,
            mtime,
            btime,
        })
    }
}

/// What the names of one inode have to be alike in to be names of the
/// same file. The first name of a group gives it, and every other name is
/// held against it.
///
/// For a file of a tree that is what statx() says of it, the hash of its
/// data if it is a regular file, and a hash of the fields the manifest
/// records for it. For a file object of a caller it is only the last one.
/// The specification asks all file objects of one `inodeToken` to have the
/// same type, mode, owner, names of the owner, modification time, size,
/// hash, device numbers, extended attributes and inode flags, and these
/// are the fields that hash is over. So a group whose extended attributes
/// change between two of its names does not go out with two versions of
/// them. Extension fields are not among them: they belong to a name and
/// not to its inode, so the names of one inode can have different ones.
#[derive(Clone, Copy, Debug)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) struct Likeness {
    seen: Option<Seen>,
    data_hash: Option<Sha256>,
    fields: Sha256,
}

impl Likeness {
    /// What statx() said of the file is there.
    const HAS_SEEN: u8 = 1 << 0;
    /// The hash of the data of the file is there.
    const HAS_DATA_HASH: u8 = 1 << 1;

    /// What a file of a tree has to be alike in with its other names,
    /// where `seen` is what statx() says of it, `data_hash` is the hash of its
    /// data, if it is a regular file, and `object` is the file object the
    /// manifest gets for this name.
    pub(crate) fn walked(seen: Seen, data_hash: Option<Sha256>, object: &FileObject) -> Likeness {
        Likeness {
            seen: Some(seen),
            data_hash,
            fields: Likeness::fields(object),
        }
    }

    /// What the file object `object` of a caller has to be alike in with
    /// the other file objects of its `inodeToken`.
    pub(crate) fn given(object: &FileObject) -> Likeness {
        Likeness {
            seen: None,
            data_hash: None,
            fields: Likeness::fields(object),
        }
    }

    /// A hash over the fields of `object` that the specification asks to be
    /// the same on all file objects of one `inodeToken`: the type, `mode`,
    /// `uid`, `gid`, `userName`, `groupName`, `mTimeNSec`, `size`,
    /// `sha256`, `major`, `minor`, `extendedAttributes` and the inode
    /// flags. They go in as the record of the object has them: a field a
    /// reader filled in or a flag that is cleared is not in the record.
    /// Every field goes in with whether it is there and with its length, so
    /// that no two sets of fields give the same bytes.
    fn fields(object: &FileObject) -> Sha256 {
        let mut hash = Sha256Context::new();
        let mut field = |value: Option<&[u8]>| {
            hash.update(&[u8::from(value.is_some())]);
            let value = value.unwrap_or_default();
            hash.update(&(value.len() as u64).to_le_bytes());
            hash.update(value);
        };
        let filled_in = object.filled_in();
        let inode = object.inode();
        let number = |value: Option<u64>| value.map(u64::to_le_bytes);
        field(Some(object.inode_type().as_str().as_bytes()));
        field(
            number(inode.mode().map(|mode| u64::from(mode.bits())))
                .as_ref()
                .map(|n| &n[..]),
        );
        field(number(inode.uid().map(u64::from)).as_ref().map(|n| &n[..]));
        field(number(inode.gid().map(u64::from)).as_ref().map(|n| &n[..]));
        field(inode.user_name().map(str::as_bytes));
        field(inode.group_name().map(str::as_bytes));
        field(number(inode.mtime_nsec()).as_ref().map(|n| &n[..]));
        let size = object.size().filter(|_| !filled_in.contains(Field::Size));
        field(number(size).as_ref().map(|n| &n[..]));
        let sha256 = object.sha256().filter(|_| !filled_in.contains(Field::Sha256));
        field(sha256.as_ref().map(|sha256| &sha256.as_bytes()[..]));
        field(number(object.major()).as_ref().map(|n| &n[..]));
        field(number(object.minor()).as_ref().map(|n| &n[..]));
        // A record has no `extendedAttributes` where there are none, so no
        // attributes and none that are listed are the same here.
        for (name, value) in inode.user_xattrs().into_iter().flatten() {
            field(Some(name.as_bytes()));
            field(Some(value));
        }
        field(None);
        for &(flag, _, _) in InodeFlags::FIELDS {
            field(Some(&[u8::from(inode.flags().get(flag) == Some(true))]));
        }
        hash.finish()
    }

    /// Whether this and `other` can be of one file. The hashes of the data
    /// only count where both have one: a file that is not a regular file
    /// has none, and neither has a file object of a caller.
    fn same_file(&self, other: &Likeness) -> bool {
        let seen = match (&self.seen, &other.seen) {
            (Some(one), Some(another)) => one.same_file(another),
            (None, None) => true,
            _ => false,
        };
        let data = match (self.data_hash, other.data_hash) {
            (Some(one), Some(another)) => one == another,
            _ => true,
        };
        seen && data && self.fields == other.fields
    }

    /// Writes this into `bytes`, as a slot of the table has it.
    fn pack(&self, bytes: &mut [u8; LIKENESS_SIZE]) {
        let mut seen = [0; SEEN_SIZE];
        if let Some(of_file) = &self.seen {
            of_file.pack(&mut seen);
        }
        let marks = [
            (self.seen.is_some(), Likeness::HAS_SEEN),
            (self.data_hash.is_some(), Likeness::HAS_DATA_HASH),
        ];
        let marks = marks
            .into_iter()
            .filter(|(there, _)| *there)
            .fold(0, |marks, (_, mark)| marks | mark);
        let mut writer = SlotWriter { bytes, at: 0 };
        writer.u8(marks);
        writer.raw(&seen);
        writer.raw(self.data_hash.unwrap_or(Sha256::EMPTY).as_bytes());
        writer.raw(self.fields.as_bytes());
        debug_assert_eq!(writer.at, LIKENESS_SIZE);
    }

    /// What `bytes` holds, which [`Likeness::pack`] wrote.
    fn unpack(bytes: &[u8; LIKENESS_SIZE]) -> io::Result<Likeness> {
        let mut reader = SlotReader { bytes };
        let marks = reader.u8()?;
        if marks & !(Likeness::HAS_SEEN | Likeness::HAS_DATA_HASH) != 0 {
            return Err(damaged());
        }
        let seen = Seen::unpack(&reader.array()?)?;
        let data_hash = Sha256::from(reader.array()?);
        let fields = Sha256::from(reader.array()?);
        Ok(Likeness {
            seen: (marks & Likeness::HAS_SEEN != 0).then_some(seen),
            data_hash: (marks & Likeness::HAS_DATA_HASH != 0).then_some(data_hash),
            fields,
        })
    }
}

/// Where the first name of a group is among the names, and how long it is.
#[derive(Clone, Copy, Debug)]
struct NameAt {
    offset: u64,
    len: u16,
}

/// A group as a slot of the table has it.
#[derive(Clone, Copy, Debug)]
struct Group {
    key: [u8; KEY_SIZE],
    /// The token of the group, [`NO_TOKEN`] until it gets one.
    token: u64,
    name: NameAt,
    likeness: Likeness,
}

impl Group {
    fn pack(&self) -> [u8; SLOT_SIZE] {
        let mut slot = [0; SLOT_SIZE];
        let mut likeness = [0; LIKENESS_SIZE];
        self.likeness.pack(&mut likeness);
        let mut writer = SlotWriter {
            bytes: &mut slot,
            at: 0,
        };
        writer.raw(&self.key);
        writer.u64(self.token);
        writer.u64(self.name.offset);
        writer.u16(self.name.len);
        writer.raw(&likeness);
        slot
    }

    fn unpack(slot: &[u8]) -> io::Result<Group> {
        let mut reader = SlotReader { bytes: slot };
        let key = reader.array()?;
        let token = reader.u64()?;
        let name = NameAt {
            offset: reader.u64()?,
            len: reader.u16()?,
        };
        let likeness = Likeness::unpack(&reader.array()?)?;
        Ok(Group {
            key,
            token,
            name,
            likeness,
        })
    }
}

/// A page of the table: how many groups it holds, whether it overflowed,
/// and its slots, of which the first ones are taken.
struct Page;

impl Page {
    /// How many groups the page `page` holds.
    fn count(page: &[u8]) -> io::Result<usize> {
        let count = usize::from(u16::from_le_bytes([page[0], page[1]]));
        if count > SLOTS {
            return Err(damaged());
        }
        Ok(count)
    }

    /// How many groups the page `page` holds, and whether it was full when
    /// a group came for it. Only a full page is ever marked as that, so a
    /// lookup that finds the mark on another page is not sent on through
    /// the whole table by it.
    fn state(page: &[u8]) -> io::Result<(usize, bool)> {
        let count = Page::count(page)?;
        let overflowed = u16::from_le_bytes([page[2], page[3]]) & OVERFLOWED != 0;
        if overflowed && count < SLOTS {
            return Err(damaged());
        }
        Ok((count, overflowed))
    }

    /// Marks the page `page` as one that overflowed.
    fn set_overflowed(page: &mut [u8]) {
        page[2..4].copy_from_slice(&OVERFLOWED.to_le_bytes());
    }

    /// The slot `index` of the page `page`.
    fn slot(page: &[u8], index: usize) -> &[u8] {
        let at = HEADER_SIZE + index * SLOT_SIZE;
        &page[at..at + SLOT_SIZE]
    }

    /// Puts `slot` into the first free slot of the page `page`, which
    /// holds `count` groups and has room for one more.
    fn push(page: &mut [u8], count: usize, slot: &[u8]) {
        let at = HEADER_SIZE + count * SLOT_SIZE;
        page[at..at + SLOT_SIZE].copy_from_slice(slot);
        // A page has room for fewer groups than two bytes count.
        page[0..2].copy_from_slice(&(count as u16 + 1).to_le_bytes());
    }

    /// Empties the page `page`: it holds no group and has no mark.
    fn clear(page: &mut [u8]) {
        page.fill(0);
    }
}

/// Where byte `at` of bytes that are kept in blocks of `size` bytes is: in
/// the block with that index, that many bytes into it.
fn place(at: u64, size: u64) -> io::Result<(usize, u64)> {
    let index = usize::try_from(at / size).map_err(|_| damaged())?;
    Ok((index, at % size))
}

/// How many of `wanted` bytes fit into a block of `size` bytes from
/// `offset` on.
fn fitting(wanted: usize, size: u64, offset: u64) -> usize {
    wanted.min(usize::try_from(size - offset).unwrap_or(usize::MAX))
}

/// Bytes of a table kept in blocks of the scratch space, one behind the
/// other: byte `at` is where [`place`] says. A block is taken from the
/// scratch space when the first byte goes into it, and every block goes
/// back to it together. A byte is read only once it was written, since a
/// block that comes from the scratch space holds what its last user left
/// there.
#[derive(Debug, Default)]
struct InBlocks {
    blocks: Vec<Block>,
}

impl InBlocks {
    /// Writes `data` at `at`, into the blocks there are and into blocks it
    /// takes from `scratch` behind them. A write that fails keeps the blocks
    /// it took, which the same bytes go into when they are written again.
    fn write(&mut self, scratch: &mut Scratch, at: u64, data: &[u8]) -> io::Result<()> {
        let size = scratch.block_size();
        let (mut at, mut rest) = (at, data);
        while !rest.is_empty() {
            let (index, offset) = place(at, size)?;
            while self.blocks.len() <= index {
                self.blocks.push(scratch.take_block()?);
            }
            let block = self.blocks.get(index).ok_or_else(damaged)?;
            let (now, later) = rest.split_at(fitting(rest.len(), size, offset));
            scratch.write_block(block, offset, now)?;
            at += now.len() as u64;
            rest = later;
        }
        Ok(())
    }

    /// Fills `buffer` with the bytes at `at`, which were written.
    fn read(&self, scratch: &Scratch, at: u64, buffer: &mut [u8]) -> io::Result<()> {
        let size = scratch.block_size();
        let (mut at, mut rest) = (at, buffer);
        while !rest.is_empty() {
            let (index, offset) = place(at, size)?;
            let block = self.blocks.get(index).ok_or_else(damaged)?;
            let part = fitting(rest.len(), size, offset);
            let (now, later) = mem::take(&mut rest).split_at_mut(part);
            scratch.read_block(block, offset, now)?;
            at += now.len() as u64;
            rest = later;
        }
        Ok(())
    }

    /// The blocks, which go back to the scratch space together with the
    /// other blocks of the table, see [`Scratch::give_blocks`].
    fn into_blocks(self) -> Vec<Block> {
        self.blocks
    }
}

/// The pages of a table on disk, in blocks of the scratch space, which are
/// read and written a page at a time: page `number` is the bytes from
/// `number` pages on. The table holds a number of them, and a page behind
/// those is empty and is never read. So a page can be written there before
/// it counts, and one that was written there but never counted is as good
/// as not there.
#[derive(Debug, Default)]
struct PageFile {
    bytes: InBlocks,
    /// How many pages the table holds.
    held: u64,
    /// How many pages were read and written.
    transfers: u64,
}

impl PageFile {
    /// Where the page `number` is among the bytes of the pages.
    fn offset(number: u64) -> u64 {
        number * PAGE_SIZE as u64
    }

    /// How many pages the table holds.
    fn held(&self) -> u64 {
        self.held
    }

    /// Reads the page `number`, which the table holds, into `page`, from the
    /// blocks it has of `scratch`.
    fn read(&mut self, scratch: &Scratch, number: u64, page: &mut [u8]) -> io::Result<()> {
        self.bytes.read(scratch, PageFile::offset(number), page)?;
        self.transfers += 1;
        Ok(())
    }

    /// Writes `page` as the page `number`, one the table holds or one behind
    /// them, which it holds once [`PageFile::hold`] says so. A block it needs
    /// for that comes from `scratch`.
    fn write(&mut self, scratch: &mut Scratch, number: u64, page: &[u8]) -> io::Result<()> {
        self.bytes.write(scratch, PageFile::offset(number), page)?;
        self.transfers += 1;
        Ok(())
    }

    /// The table holds `count` pages from now on, or as many as it held if
    /// those are more. The pages behind those it held were written.
    fn hold(&mut self, count: u64) {
        self.held = self.held.max(count);
    }

    /// The blocks of the pages.
    fn into_blocks(self) -> Vec<Block> {
        self.bytes.into_blocks()
    }
}

/// The pages of a table on disk, in blocks of the scratch space, with those
/// of them that memory holds. A page that is asked for takes the place in
/// the cache its number gives it, and the page that was there is written
/// out first if it changed. A page that a change of several pages changed,
/// and whose place holds another page that changed, waits beside the cache
/// instead until the next such change writes it out.
#[derive(Debug)]
struct DiskPages {
    file: PageFile,
    /// The pages memory holds, one after the other.
    cache: Vec<u8>,
    /// The number of the page in each place, [`DiskPages::NONE`] for
    /// none.
    numbers: Vec<u64>,
    /// Whether the page in each place changed since it was read.
    changed: Vec<bool>,
    /// The pages that changed and wait beside the cache, with their
    /// numbers.
    waiting: Vec<(u64, Vec<u8>)>,
}

impl DiskPages {
    /// The number of no page.
    const NONE: u64 = u64::MAX;

    /// The pages of `file`, with `cached` of them in memory at a time.
    fn new(file: PageFile, cached: usize) -> DiskPages {
        DiskPages {
            file,
            cache: vec![0; cached * PAGE_SIZE],
            numbers: vec![DiskPages::NONE; cached],
            changed: vec![false; cached],
            waiting: Vec::new(),
        }
    }

    /// The place the page `number` takes in the cache.
    fn place_of(&self, number: u64) -> usize {
        // The remainder is less than the number of places.
        (number % self.numbers.len() as u64) as usize
    }

    /// Where the page `number` waits beside the cache, if it does.
    fn waiting_at(&self, number: u64) -> Option<usize> {
        self.waiting.iter().position(|(waiting, _)| *waiting == number)
    }

    /// Writes the page in the place `place` out, if it changed.
    fn write_out(&mut self, scratch: &mut Scratch, place: usize) -> io::Result<()> {
        if self.changed[place] {
            let page = &self.cache[place * PAGE_SIZE..(place + 1) * PAGE_SIZE];
            self.file.write(scratch, self.numbers[place], page)?;
            self.changed[place] = false;
        }
        Ok(())
    }

    /// Writes the pages out that wait beside the cache.
    fn write_waiting(&mut self, scratch: &mut Scratch) -> io::Result<()> {
        while let Some((number, page)) = self.waiting.last() {
            self.file.write(scratch, *number, page)?;
            self.waiting.pop();
        }
        Ok(())
    }

    /// Writes every page that changed out: those that wait beside the
    /// cache, and those in it. The tests do, before they change the file.
    #[cfg(test)]
    fn flush(&mut self, scratch: &mut Scratch) -> io::Result<()> {
        self.write_waiting(scratch)?;
        (0..self.numbers.len()).try_for_each(|place| self.write_out(scratch, place))
    }

    /// The place of the page `number`, which the table holds and which does
    /// not wait beside the cache, read if memory does not hold it.
    fn load(&mut self, scratch: &mut Scratch, number: u64) -> io::Result<usize> {
        if number >= self.file.held() {
            return Err(damaged());
        }
        let place = self.place_of(number);
        if self.numbers[place] != number {
            self.write_out(scratch, place)?;
            // The place holds no page until the read went through.
            self.numbers[place] = DiskPages::NONE;
            let page = &mut self.cache[place * PAGE_SIZE..(place + 1) * PAGE_SIZE];
            self.file.read(scratch, number, page)?;
            self.numbers[place] = number;
        }
        Ok(place)
    }

    /// The page `number`, which the table holds, to look at.
    fn page(&mut self, scratch: &mut Scratch, number: u64) -> io::Result<&[u8]> {
        if let Some(index) = self.waiting_at(number) {
            return Ok(&self.waiting[index].1);
        }
        let place = self.load(scratch, number)?;
        Ok(&self.cache[place * PAGE_SIZE..(place + 1) * PAGE_SIZE])
    }

    /// The page `number`, which the table holds, to change.
    fn page_mut(&mut self, scratch: &mut Scratch, number: u64) -> io::Result<&mut [u8]> {
        if let Some(index) = self.waiting_at(number) {
            return Ok(&mut self.waiting[index].1);
        }
        let place = self.load(scratch, number)?;
        self.changed[place] = true;
        Ok(&mut self.cache[place * PAGE_SIZE..(place + 1) * PAGE_SIZE])
    }

    /// Copies the page `number` as it is into `page`, without taking it
    /// into the cache: one behind the pages the table holds is empty.
    fn copy(&mut self, scratch: &Scratch, number: u64, page: &mut [u8]) -> io::Result<()> {
        if let Some(index) = self.waiting_at(number) {
            page.copy_from_slice(&self.waiting[index].1);
        } else if number >= self.file.held() {
            Page::clear(page);
        } else if self.numbers[self.place_of(number)] == number {
            let place = self.place_of(number);
            page.copy_from_slice(&self.cache[place * PAGE_SIZE..(place + 1) * PAGE_SIZE]);
        } else {
            self.file.read(scratch, number, page)?;
        }
        Ok(())
    }

    /// Puts `page` in as the page `number`, which the table holds and which
    /// changed, where that writes nothing: into its place in the cache,
    /// where that holds it or a page that did not change, and beside the
    /// cache otherwise.
    fn put(&mut self, number: u64, page: Vec<u8>) {
        if let Some(index) = self.waiting_at(number) {
            self.waiting[index].1 = page;
            return;
        }
        let place = self.place_of(number);
        if self.numbers[place] == number || !self.changed[place] {
            self.cache[place * PAGE_SIZE..(place + 1) * PAGE_SIZE].copy_from_slice(&page);
            self.numbers[place] = number;
            self.changed[place] = true;
        } else {
            self.waiting.push((number, page));
        }
    }
}

/// The pages of the table, where they are.
#[derive(Debug)]
enum Store {
    /// In memory, one after the other.
    Memory(Vec<u8>),
    /// In blocks of the scratch space.
    Disk(DiskPages),
}

impl Store {
    /// The blocks of the pages, if they are in any.
    fn into_blocks(self) -> Vec<Block> {
        match self {
            Store::Disk(pages) => pages.file.into_blocks(),
            Store::Memory(_) => Vec::new(),
        }
    }

    /// How many pages were read from the scratch space and written to it
    /// for these pages: none for pages in memory.
    fn transfers(&self) -> u64 {
        match self {
            Store::Memory(_) => 0,
            Store::Disk(disk) => disk.file.transfers,
        }
    }

    /// How many pages there are.
    fn pages(&self) -> u64 {
        match self {
            Store::Memory(pages) => (pages.len() / PAGE_SIZE) as u64,
            Store::Disk(disk) => disk.file.held(),
        }
    }

    /// The page `number`, which there is, to look at.
    fn page(&mut self, scratch: &mut Scratch, number: u64) -> io::Result<&[u8]> {
        match self {
            Store::Memory(pages) => {
                let at = usize::try_from(number).map_err(|_| damaged())? * PAGE_SIZE;
                pages.get(at..at + PAGE_SIZE).ok_or_else(damaged)
            }
            Store::Disk(disk) => disk.page(scratch, number),
        }
    }

    /// The page `number`, which there is, to change.
    fn page_mut(&mut self, scratch: &mut Scratch, number: u64) -> io::Result<&mut [u8]> {
        match self {
            Store::Memory(pages) => {
                let at = usize::try_from(number).map_err(|_| damaged())? * PAGE_SIZE;
                pages.get_mut(at..at + PAGE_SIZE).ok_or_else(damaged)
            }
            Store::Disk(disk) => disk.page_mut(scratch, number),
        }
    }

    /// Copies the page `number` as it is into `page`, without changing what
    /// memory holds of the pages: one behind all the pages is empty.
    fn copy(&mut self, scratch: &Scratch, number: u64, page: &mut [u8]) -> io::Result<()> {
        if number >= self.pages() {
            Page::clear(page);
            return Ok(());
        }
        match self {
            Store::Memory(pages) => {
                let at = usize::try_from(number).map_err(|_| damaged())? * PAGE_SIZE;
                page.copy_from_slice(pages.get(at..at + PAGE_SIZE).ok_or_else(damaged)?);
                Ok(())
            }
            Store::Disk(disk) => disk.copy(scratch, number, page),
        }
    }

    /// Writes the pages out that a change of several pages before left
    /// waiting beside the cache.
    fn write_waiting(&mut self, scratch: &mut Scratch) -> io::Result<()> {
        match self {
            Store::Memory(_) => Ok(()),
            Store::Disk(disk) => disk.write_waiting(scratch),
        }
    }

    /// Makes room in memory for `count` more pages behind all the others,
    /// if they are in memory, at once and not a page at a time.
    fn reserve(&mut self, count: u64) {
        if let Store::Memory(pages) = self {
            let more = usize::try_from(count).unwrap_or(usize::MAX).saturating_mul(PAGE_SIZE);
            if pages.capacity() - pages.len() < more {
                pages.reserve_exact(more);
            }
        }
    }

    /// Takes the pages that `changes` changed. The pages behind all the
    /// others come first, which on disk are written into blocks of
    /// `scratch` and count only once all of them are there. The others
    /// change in memory, in the cache or beside it, which can't fail. So
    /// where this fails, no page changed.
    fn take(&mut self, scratch: &mut Scratch, changes: Changes) -> io::Result<()> {
        let pages = self.pages();
        let (new, old): (Vec<_>, Vec<_>) = changes
            .pages
            .into_iter()
            .filter(|(_, (_, changed))| *changed)
            .map(|(number, (page, _))| (number, page))
            .partition(|(number, _)| *number >= pages);
        // The new pages follow the others, without a gap: a group goes
        // from one page to the next.
        if !new
            .iter()
            .map(|(number, _)| *number)
            .eq(pages..pages + new.len() as u64)
        {
            return Err(damaged());
        }
        match self {
            Store::Memory(table) => {
                let mut places = Vec::with_capacity(old.len());
                for (number, _) in &old {
                    places.push(usize::try_from(*number).map_err(|_| damaged())? * PAGE_SIZE);
                }
                let more = new.len() * PAGE_SIZE;
                if table.capacity() - table.len() < more {
                    table.reserve_exact(more);
                }
                for (at, (_, page)) in places.into_iter().zip(&old) {
                    table[at..at + PAGE_SIZE].copy_from_slice(page);
                }
                for (_, page) in &new {
                    table.extend_from_slice(page);
                }
            }
            Store::Disk(disk) => {
                for (number, page) in &new {
                    disk.file.write(scratch, *number, page)?;
                }
                disk.file.hold(pages + new.len() as u64);
                for (number, page) in old {
                    disk.put(number, page);
                }
            }
        }
        Ok(())
    }
}

/// Pages that change together, in a split or where a group goes past the
/// page its key belongs into: copies of the pages as they are, which change
/// here and go back to the table all at once, see [`Store::take`]. Each
/// page is copied the first time it is asked for.
#[derive(Debug, Default)]
struct Changes {
    /// The pages by their numbers, each with whether it changed.
    pages: BTreeMap<u64, (Vec<u8>, bool)>,
}

impl Changes {
    /// The copy of the page `number` of `store`, whose blocks are in
    /// `scratch`, and whether it changed.
    fn copy_of(&mut self, store: &mut Store, scratch: &Scratch, number: u64) -> io::Result<&mut (Vec<u8>, bool)> {
        if !self.pages.contains_key(&number) {
            if self.pages.len() >= MOST_CHANGED_PAGES {
                return Err(too_full());
            }
            let mut page = vec![0; PAGE_SIZE];
            store.copy(scratch, number, &mut page)?;
            self.pages.insert(number, (page, false));
        }
        self.pages.get_mut(&number).ok_or_else(damaged)
    }

    /// The page `number` of `store`, to look at.
    fn page(&mut self, store: &mut Store, scratch: &Scratch, number: u64) -> io::Result<&[u8]> {
        Ok(&self.copy_of(store, scratch, number)?.0)
    }

    /// The page `number` of `store`, to change.
    fn page_mut(&mut self, store: &mut Store, scratch: &Scratch, number: u64) -> io::Result<&mut [u8]> {
        let (page, changed) = self.copy_of(store, scratch, number)?;
        *changed = true;
        Ok(page)
    }

    /// Puts the group `slot` into the page `home` or into the next page
    /// behind it that has room, marking the pages it passes, in the copies
    /// of the pages of `store`.
    fn place(&mut self, store: &mut Store, scratch: &Scratch, home: u64, slot: &[u8]) -> io::Result<()> {
        let mut number = home;
        loop {
            let (count, overflowed) = Page::state(self.page(store, scratch, number)?)?;
            if count < SLOTS {
                Page::push(self.page_mut(store, scratch, number)?, count, slot);
                return Ok(());
            }
            if !overflowed {
                Page::set_overflowed(self.page_mut(store, scratch, number)?);
            }
            number += 1;
        }
    }
}

/// The first names of the groups, one behind the other, which an error
/// about another name of a group names.
#[derive(Debug)]
enum Names {
    /// In memory.
    Memory(Vec<u8>),
    /// In blocks of the scratch space, a name across two of them where it
    /// comes to the end of one, but for the last names, which are gathered
    /// in memory and written out together.
    Disk {
        bytes: InBlocks,
        /// How many bytes the blocks hold.
        written: u64,
        /// The names that are still to be written.
        pending: Vec<u8>,
    },
}

impl Names {
    /// How many bytes of names memory holds.
    fn in_memory(&self) -> usize {
        match self {
            Names::Memory(names) => names.len(),
            Names::Disk { pending, .. } => pending.len(),
        }
    }

    /// Adds `name` and returns where it is. Names that are written out go
    /// into blocks of `scratch`.
    fn push(&mut self, scratch: &mut Scratch, name: &Name) -> io::Result<NameAt> {
        let bytes = name.as_str().as_bytes();
        // A name is at most Name::MAX_LEN bytes long.
        let len = u16::try_from(bytes.len()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        match self {
            Names::Memory(names) => {
                let offset = names.len() as u64;
                names.extend_from_slice(bytes);
                Ok(NameAt { offset, len })
            }
            Names::Disk {
                bytes: blocks,
                written,
                pending,
            } => {
                if pending.len() + bytes.len() > NAMES_BUFFER_SIZE {
                    blocks.write(scratch, *written, pending)?;
                    *written += pending.len() as u64;
                    pending.clear();
                }
                let offset = *written + pending.len() as u64;
                pending.extend_from_slice(bytes);
                Ok(NameAt { offset, len })
            }
        }
    }

    /// The name at `at`, from the blocks of `scratch` where it was written
    /// out.
    fn get(&self, scratch: &Scratch, at: NameAt) -> io::Result<NameBuf> {
        let len = usize::from(at.len);
        let mut bytes = vec![0; len];
        match self {
            Names::Memory(names) => {
                let start = usize::try_from(at.offset).map_err(|_| damaged())?;
                bytes.copy_from_slice(
                    names
                        .get(start..)
                        .and_then(|rest| rest.get(..len))
                        .ok_or_else(damaged)?,
                );
            }
            Names::Disk {
                bytes: blocks,
                written,
                pending,
            } => match at.offset.checked_sub(*written) {
                Some(start) => {
                    let start = usize::try_from(start).map_err(|_| damaged())?;
                    bytes.copy_from_slice(
                        pending
                            .get(start..)
                            .and_then(|rest| rest.get(..len))
                            .ok_or_else(damaged)?,
                    );
                }
                None if at.offset.checked_add(len as u64).is_some_and(|end| end <= *written) => {
                    blocks.read(scratch, at.offset, &mut bytes)?
                }
                None => return Err(damaged()),
            },
        }
        let name = String::from_utf8(bytes).map_err(|_| damaged())?;
        // The name of the root is a name as well, the one without bytes.
        if name.is_empty() {
            return Ok(NameBuf::default());
        }
        NameBuf::new(name).map_err(|_| damaged())
    }

    /// Takes back the name that was added last, at `at`, whose group did
    /// not go in.
    fn forget(&mut self, at: NameAt) {
        match self {
            Names::Memory(names) => {
                if let Ok(start) = usize::try_from(at.offset) {
                    names.truncate(start);
                }
            }
            Names::Disk { written, pending, .. } => {
                if let Some(start) = at
                    .offset
                    .checked_sub(*written)
                    .and_then(|start| usize::try_from(start).ok())
                {
                    pending.truncate(start);
                }
            }
        }
    }

    /// The blocks of the names, if they are in any.
    fn into_blocks(self) -> Vec<Block> {
        match self {
            Names::Disk { bytes, .. } => bytes.into_blocks(),
            Names::Memory(_) => Vec::new(),
        }
    }
}

/// What the table is doing to make room.
#[derive(Debug)]
enum Growth {
    /// Nothing.
    None,
    /// Its pages and its names, which were in memory, are written to blocks
    /// of the scratch space as they are: so many bytes of the pages, and
    /// then of the names, are there.
    Moving {
        pages: PageFile,
        names: InBlocks,
        written: usize,
    },
}

/// What it comes to that a name of a group was noted.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Noted {
    /// It is the first name of its group.
    First,
    /// It is another name of a group, of the same file as the first one.
    Again,
    /// It is another name of a group, and it does not show the file the
    /// first name of the group showed, which is this one.
    Differs(NameBuf),
}

impl Noted {
    /// Fails for the name `name`, which was noted, if it does not show the
    /// file the first name of its group showed. Two names of one inode
    /// that differ are a hard-link mismatch that names both, also where
    /// `name` was noted before: a group keeps its first name and no other.
    /// The first name itself, noted again, names a file that changed.
    pub(crate) fn check(self, name: &Name) -> Result<(), Error> {
        match self {
            Noted::First | Noted::Again => Ok(()),
            Noted::Differs(first) if first == *name => Err(Failure::Changed.into_error(name)),
            Noted::Differs(first) => {
                let message = format!(
                    "{}: is a name of the inode of '{}', but does not show the same file",
                    TreeSubject(name),
                    first.as_str().escape_debug()
                );
                Err(Error::new(ErrorKind::HardlinkMismatch, message)
                    .named(name.as_str())
                    .linked(first))
            }
        }
    }
}

/// How large a table gets in memory and how much of it memory holds once
/// it is on disk.
#[derive(Clone, Copy, Debug)]
pub(crate) struct TableLimits {
    /// About how many bytes the pages and the names take in memory, while a
    /// round goes on as well. A change of several pages holds copies of up
    /// to 64 pages on top, and a page that groups are passed on to behind
    /// the others can make the pages move in memory once, old and new side
    /// by side for a moment.
    pub(crate) memory: usize,
    /// How many pages the table starts with, a power of two.
    pub(crate) first_pages: u64,
    /// How many pages of a table on disk memory holds.
    pub(crate) cached_pages: usize,
}

/// The table of the groups of hard links, see the documentation of this
/// module.
#[derive(Debug)]
pub(crate) struct HardlinkTable {
    store: Store,
    names: Names,
    /// The level, a power of two once the table has pages, see the
    /// documentation of this module.
    level: u64,
    /// How many pages of the level the round that goes on split.
    split: u64,
    /// How many groups the table held when the round that goes on began
    /// with its first split, if one does.
    round: Option<u64>,
    /// How many groups the table holds.
    groups: u64,
    /// How many groups have a token.
    tokens: u64,
    /// How many pages were read from the scratch file and written to it to
    /// hand out tokens.
    token_transfers: u64,
    growth: Growth,
    /// What hashes the keys.
    hasher: KeyHash,
    limits: TableLimits,
    /// How many splits added more than one page, which random hashes hardly
    /// ever make them do, and which the tests make sure come.
    #[cfg(test)]
    shapes: tests::SplitShapes,
}

/// What hashes the keys of a table: SipHash with keys of its own, so that a
/// tree cannot pick inode numbers that all go to one page. A test can
/// choose the hash instead, so that a run comes out the same again, and so
/// that keys go to the pages it wants them in.
#[derive(Clone, Debug)]
struct KeyHash {
    random: RandomState,
    /// The hash a test chose, if it did.
    #[cfg(test)]
    chosen: Option<tests::ChosenHash>,
}

impl KeyHash {
    /// A hash with keys of its own.
    fn new() -> KeyHash {
        KeyHash {
            random: RandomState::new(),
            #[cfg(test)]
            chosen: None,
        }
    }

    /// The hash of the key `key`.
    fn hash(&self, key: &[u8]) -> u64 {
        #[cfg(test)]
        if let Some(chosen) = &self.chosen {
            return chosen.hash(key);
        }
        self.random.hash_one(key)
    }
}

impl HardlinkTable {
    /// A table without groups, which takes no room yet.
    pub(crate) fn new() -> HardlinkTable {
        HardlinkTable::with_limits(TableLimits {
            memory: MEMORY_LIMIT,
            first_pages: FIRST_PAGES,
            cached_pages: CACHED_PAGES,
        })
    }

    /// A table that takes as much memory as `limits` says.
    pub(crate) fn with_limits(limits: TableLimits) -> HardlinkTable {
        HardlinkTable {
            store: Store::Memory(Vec::new()),
            names: Names::Memory(Vec::new()),
            level: 0,
            split: 0,
            round: None,
            groups: 0,
            tokens: 0,
            token_transfers: 0,
            growth: Growth::None,
            hasher: KeyHash::new(),
            limits,
            #[cfg(test)]
            shapes: tests::SplitShapes::default(),
        }
    }

    /// The page the key `key` belongs into, in a table whose keys `hasher`
    /// hashes, at the level `level` with `split` of its pages split.
    fn address(hasher: &KeyHash, key: &[u8], level: u64, split: u64) -> u64 {
        let wide = hasher.hash(key) & (2 * level - 1);
        if wide < level + split {
            wide
        } else {
            wide - level
        }
    }

    /// The page the key `key` belongs into.
    fn home(&self, key: &[u8]) -> u64 {
        HardlinkTable::address(&self.hasher, key, self.level, self.split)
    }

    /// Whether one more group takes the table over three quarters of the
    /// room of its level.
    fn is_full(&self) -> bool {
        (self.groups + 1) * 4 > self.level * SLOTS as u64 * 3
    }

    /// How many pages of the level are split before the table takes
    /// another group: in a round [`PACE`] for every group the round took
    /// and for the next one, but no more than the level has. Outside a
    /// round none, but where one more group takes the table over three
    /// quarters of its room: then a round begins with the next split.
    fn splits_due(&self) -> u64 {
        let began = match self.round {
            Some(began) => began,
            None if self.is_full() => self.groups,
            None => return 0,
        };
        (PACE * (self.groups + 1 - began)).min(self.level)
    }

    /// Whether the table, which is in memory, moves to disk before it takes
    /// another group: its pages and the first names of its groups, with
    /// room for one more name, would take more memory than its limit. While
    /// a round goes on memory holds the pages of the level and twice as
    /// many as well for a while, as it makes room for those the round adds.
    fn must_move(&self) -> bool {
        let Store::Memory(pages) = &self.store else {
            return false;
        };
        let in_pages = if self.round.is_some() || self.is_full() {
            usize::try_from(self.level)
                .unwrap_or(usize::MAX)
                .saturating_mul(3 * PAGE_SIZE)
        } else {
            pages.len()
        };
        let needed = self
            .names
            .in_memory()
            .saturating_add(Name::MAX_LEN)
            .saturating_add(in_pages);
        !pages.is_empty() && needed > self.limits.memory
    }

    /// Does a part of what is to do before the table takes another group,
    /// and returns whether it is done: the pages that are due are split,
    /// see the documentation of this module, and what does not fit into
    /// memory is on disk. `budget` is about how many bytes are read and
    /// written for it now. A split costs a page of it at least, and once it
    /// began it goes on beyond the budget until it is done. The blocks the
    /// table takes come from `scratch`, and those of a move to disk that
    /// fails go back to it.
    ///
    /// A caller that works in steps calls this until it returns true
    /// before it notes a name. [`HardlinkTable::note`] does all that is
    /// left of it at once.
    ///
    /// Where the scratch file cannot be made, read or written this fails,
    /// and the table is as it was before the split that failed. The splits
    /// before it stay, and the next call tries that split again. A move to
    /// disk that fails is given up, the table is in memory as it was, and
    /// the next call begins the move again.
    pub(crate) fn make_room(&mut self, scratch: &mut Scratch, budget: u64) -> io::Result<bool> {
        // A table without groups takes no room before the first one comes,
        // which a tree without hard links never has.
        if self.store.pages() == 0 {
            return Ok(true);
        }
        self.grow(scratch, budget)
    }

    /// Does a part of a move to disk that [`HardlinkTable::make_room`]
    /// began and did not finish, and returns whether it is done. `budget`
    /// is about how many bytes are written for it now. A move that fails
    /// gives the blocks it took back to `scratch`.
    ///
    /// A round of splits needs no finishing: the table finds every group
    /// between any two splits. So this is all that is left to do once no
    /// more names come and the groups get their tokens, and it begins
    /// nothing. [`HardlinkTable::token`] does all that is left of it at
    /// once.
    pub(crate) fn settle(&mut self, scratch: &mut Scratch, budget: u64) -> io::Result<bool> {
        let mut left = budget;
        self.advance(scratch, &mut left)
    }

    /// What [`HardlinkTable::make_room`] does: one thing after the other
    /// begins and is finished, until the table has room or the budget is
    /// used up.
    fn grow(&mut self, scratch: &mut Scratch, budget: u64) -> io::Result<bool> {
        let mut left = budget;
        loop {
            if !self.advance(scratch, &mut left)? {
                return Ok(false);
            }
            if self.store.pages() == 0 {
                // The first group: the first pages.
                let size = usize::try_from(self.limits.first_pages).map_err(|_| damaged())? * PAGE_SIZE;
                self.store = Store::Memory(vec![0; size]);
                self.level = self.limits.first_pages;
            }
            if self.must_move() {
                self.begin_move();
                continue;
            }
            if self.split >= self.splits_due() {
                return Ok(true);
            }
            if left == 0 {
                return Ok(false);
            }
            left = left.saturating_sub(self.split_once(scratch)?);
        }
    }

    /// Begins to move the table, which is in memory, to disk, into blocks of
    /// the scratch space, which the move takes as it writes.
    fn begin_move(&mut self) {
        self.growth = Growth::Moving {
            pages: PageFile::default(),
            names: InBlocks::default(),
            written: 0,
        };
    }

    /// Goes on with a move to disk that began until it is finished or
    /// `left` is used up, and returns whether it is finished. `left` is how
    /// many bytes may still be written. The blocks of a move that fails go
    /// back to `scratch`, and the table is in memory as it was.
    fn advance(&mut self, scratch: &mut Scratch, left: &mut u64) -> io::Result<bool> {
        loop {
            let Growth::Moving {
                mut pages,
                mut names,
                written,
            } = mem::replace(&mut self.growth, Growth::None)
            else {
                return Ok(true);
            };
            let (Store::Memory(table), Names::Memory(first)) = (&self.store, &self.names) else {
                scratch.give_blocks(pages.into_blocks().into_iter().chain(names.into_blocks()).collect());
                return Err(damaged());
            };
            if *left == 0 {
                self.growth = Growth::Moving { pages, names, written };
                return Ok(false);
            }
            // A page at least, as for a split, and whole pages of the
            // table.
            let most = usize::try_from(*left).unwrap_or(usize::MAX).max(PAGE_SIZE);
            let (moved, done) = match written.checked_sub(table.len()) {
                None => {
                    let end = table.len().min(written.saturating_add(most - most % PAGE_SIZE));
                    let moved = (written..end)
                        .step_by(PAGE_SIZE)
                        .try_for_each(|at| pages.write(scratch, (at / PAGE_SIZE) as u64, &table[at..at + PAGE_SIZE]));
                    (moved, end)
                }
                Some(at) => {
                    let end = first.len().min(at.saturating_add(most));
                    (names.write(scratch, at as u64, &first[at..end]), table.len() + end)
                }
            };
            if let Err(e) = moved {
                // The move is given up, and the blocks it took go back: the
                // table is in memory as it was.
                scratch.give_blocks(pages.into_blocks().into_iter().chain(names.into_blocks()).collect());
                return Err(e);
            }
            *left = left.saturating_sub((done - written) as u64);
            if done < table.len() + first.len() {
                self.growth = Growth::Moving {
                    pages,
                    names,
                    written: done,
                };
                continue;
            }
            pages.hold((table.len() / PAGE_SIZE) as u64);
            let named = first.len() as u64;
            self.store = Store::Disk(DiskPages::new(pages, self.limits.cached_pages));
            self.names = Names::Disk {
                bytes: names,
                written: named,
                pending: Vec::with_capacity(NAMES_BUFFER_SIZE),
            };
        }
    }

    /// Splits the next page of the round that goes on, see the
    /// documentation of this module, and returns what that read and wrote,
    /// in bytes of a budget: a page at least. Where it fails the table is
    /// as it was.
    fn split_once(&mut self, scratch: &mut Scratch) -> io::Result<u64> {
        let before = self.store.transfers();
        // What a change before could not put into the cache goes out
        // first, so that no more than one change waits.
        self.store.write_waiting(scratch)?;
        let split = self.split;
        let mut changes = Changes::default();
        // The page and the pages behind it that groups pass, up to the first
        // page from it on without a mark. Those before it stay as they are,
        // see the documentation of this module.
        let mut last = split;
        while Page::state(changes.page(&mut self.store, scratch, last)?)?.1 {
            last += 1;
        }
        // Every group of these pages comes out, in the order of the pages,
        // and goes in again where its key belongs into once this page is
        // split.
        let mut taken = Vec::new();
        for number in split..=last {
            let page = changes.page_mut(&mut self.store, scratch, number)?;
            for index in 0..Page::count(page)? {
                taken.extend_from_slice(Page::slot(page, index));
            }
            Page::clear(page);
        }
        for slot in taken.chunks_exact(SLOT_SIZE) {
            let home = HardlinkTable::address(&self.hasher, &slot[..KEY_SIZE], self.level, split + 1);
            changes.place(&mut self.store, scratch, home, slot)?;
        }
        // The page the split adds is there, also where no group went into
        // it.
        let added = self.level + split;
        if added >= self.store.pages() {
            changes.page_mut(&mut self.store, scratch, added)?;
        }
        // Memory takes room for the rest of the round at once.
        self.store.reserve(self.level - split);
        #[cfg(test)]
        let pages = self.store.pages();
        self.store.take(scratch, changes)?;
        #[cfg(test)]
        self.shapes.saw(self.store.pages() - pages);
        // Nothing fails from here on: the split counts, and the first one
        // of a round begins it.
        self.round.get_or_insert(self.groups);
        self.split += 1;
        if self.split == self.level {
            self.level *= 2;
            self.split = 0;
            self.round = None;
        }
        Ok((self.store.transfers() - before).max(1) * PAGE_COST)
    }

    /// Puts the group `slot` into the page its key belongs into, or into the
    /// next page behind it that has room. Where that is the page itself,
    /// which is the most common, only that page changes, in the cache. A
    /// group that goes past it marks the pages it passes as well, and a page
    /// behind all the others can be new: those pages change as those of a
    /// split do. Where this fails, the table is as it was.
    fn place(&mut self, scratch: &mut Scratch, slot: &[u8]) -> io::Result<()> {
        let home = self.home(&slot[..KEY_SIZE]);
        let (count, _) = Page::state(self.store.page(scratch, home)?)?;
        if count < SLOTS {
            // The page is in memory now, so this reads and writes nothing.
            Page::push(self.store.page_mut(scratch, home)?, count, slot);
            return Ok(());
        }
        self.store.write_waiting(scratch)?;
        let mut changes = Changes::default();
        changes.place(&mut self.store, scratch, home, slot)?;
        self.store.take(scratch, changes)
    }

    /// Where the group of the key `key` is: its page and its slot there.
    /// Pages on disk are read from `scratch`.
    fn find(&mut self, scratch: &mut Scratch, key: &[u8; KEY_SIZE]) -> io::Result<Option<(u64, usize)>> {
        let pages = self.store.pages();
        if pages == 0 {
            return Ok(None);
        }
        let mut number = self.home(key);
        while number < pages {
            let page = self.store.page(scratch, number)?;
            let (count, overflowed) = Page::state(page)?;
            if let Some(index) = (0..count).find(|&index| Page::slot(page, index)[..KEY_SIZE] == key[..]) {
                return Ok(Some((number, index)));
            }
            if !overflowed {
                return Ok(None);
            }
            number += 1;
        }
        // The last page passed a group on to a page that is not there.
        Err(damaged())
    }

    /// Notes that the file `name` is a name of the group `key`, a file
    /// that is `likeness`. The first name of a group makes the group. Every
    /// other one is held against the first: it is a name of the same
    /// file, or it is not, and then the first name comes back for the
    /// error.
    ///
    /// Where this fails, the table is as it was before the split or the
    /// step that failed, see [`HardlinkTable::make_room`], and a group that
    /// did not go in did not take its name either.
    pub(crate) fn note(
        &mut self,
        scratch: &mut Scratch,
        key: &GroupKey,
        name: &Name,
        likeness: &Likeness,
    ) -> io::Result<Noted> {
        // A move to disk that began is finished first.
        while !self.settle(scratch, u64::MAX)? {}
        let key = key.pack();
        if let Some((number, index)) = self.find(scratch, &key)? {
            let group = Group::unpack(Page::slot(self.store.page(scratch, number)?, index))?;
            if group.likeness.same_file(likeness) {
                return Ok(Noted::Again);
            }
            return Ok(Noted::Differs(self.names.get(scratch, group.name)?));
        }
        let empty = self.groups == 0;
        if let Err(e) = self.add(scratch, key, name, likeness) {
            if empty {
                // A table without groups takes no room, also after a first
                // group that did not go in.
                let mut none = HardlinkTable::with_limits(self.limits);
                none.hasher = self.hasher.clone();
                mem::replace(self, none).give_back(scratch);
            }
            return Err(e);
        }
        Ok(Noted::First)
    }

    /// Adds the group of the key `key` with its first name, `name`, which
    /// is a file that is `likeness`: after the room it needs, its name, and
    /// then the group, which takes its name back if it does not go in.
    fn add(&mut self, scratch: &mut Scratch, key: [u8; KEY_SIZE], name: &Name, likeness: &Likeness) -> io::Result<()> {
        while !self.grow(scratch, u64::MAX)? {}
        let at = self.names.push(scratch, name)?;
        let group = Group {
            key,
            token: NO_TOKEN,
            name: at,
            likeness: *likeness,
        };
        if let Err(e) = self.place(scratch, &group.pack()) {
            self.names.forget(at);
            return Err(e);
        }
        self.groups += 1;
        Ok(())
    }

    /// The `inodeToken` of the group `key`, which has to be there. A group
    /// gets its token when it is first asked for, the next number from 1
    /// on. So asked in the order of the manifest, the groups are numbered
    /// in the order the specification wants.
    ///
    /// A table on disk reads the page of the group from the scratch file
    /// where memory does not hold it, and writes out the page that makes
    /// room for it if that one changed. [`HardlinkTable::token_cost`] says
    /// what that comes to. A move to disk that began is finished first,
    /// with `scratch`, see [`HardlinkTable::settle`].
    pub(crate) fn token(&mut self, scratch: &mut Scratch, key: &GroupKey) -> io::Result<NonZeroU64> {
        while !self.settle(scratch, u64::MAX)? {}
        let before = self.store.transfers();
        let token = self.token_of(scratch, key);
        self.token_transfers += self.store.transfers() - before;
        token
    }

    /// What the tokens that were handed out so far cost, in bytes of a
    /// budget: [`PAGE_COST`] for every page that was read from the scratch
    /// file of the table or written to it for them. A token that the pages
    /// in memory answer costs nothing, and so no token of a table in memory
    /// does.
    pub(crate) fn token_cost(&self) -> u64 {
        self.token_transfers * PAGE_COST
    }

    /// What [`HardlinkTable::token`] does, once nothing is left to finish.
    fn token_of(&mut self, scratch: &mut Scratch, key: &GroupKey) -> io::Result<NonZeroU64> {
        let (number, index) = self.find(scratch, &key.pack())?.ok_or_else(damaged)?;
        let at = HEADER_SIZE + index * SLOT_SIZE + TOKEN_AT;
        let page = self.store.page(scratch, number)?;
        let token = u64::from_le_bytes(*page[at..].first_chunk().ok_or_else(damaged)?);
        if let Some(token) = NonZeroU64::new(token) {
            // No group has a token that was not handed out.
            return if token.get() <= self.tokens {
                Ok(token)
            } else {
                Err(damaged())
            };
        }
        let next = NonZeroU64::new(self.tokens + 1).ok_or_else(damaged)?;
        self.store.page_mut(scratch, number)?[at..at + size_of::<u64>()].copy_from_slice(&next.get().to_le_bytes());
        self.tokens = next.get();
        Ok(next)
    }

    /// Gives the table up, with every block of the scratch space it has:
    /// those of its pages and of its names, and those of a move to disk that
    /// is not finished. They go back to `scratch` together, which empties
    /// its file without punching them first where they are the last ones
    /// out, see [`Scratch::give_blocks`]. Whoever has the table calls this
    /// where the manifest is written or given up. A table that is dropped
    /// keeps its blocks from going back.
    pub(crate) fn give_back(self, scratch: &mut Scratch) {
        let mut blocks = self.store.into_blocks();
        blocks.extend(self.names.into_blocks());
        if let Growth::Moving { pages, names, .. } = self.growth {
            blocks.extend(pages.into_blocks());
            blocks.extend(names.into_blocks());
        }
        scratch.give_blocks(blocks);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::faults::{Call, Faults};
    use crate::sys::ScratchFile;
    use crate::testing::{name, OpenFile, TempDir};
    use crate::tree::InodeId;
    use crate::InodeType;
    use rustix::io::Errno;
    use std::collections::{HashMap, HashSet};
    use std::env;
    use std::fs;
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::time::Instant;

    /// Scratch space in a directory of its own.
    fn scratch(name: &str) -> (TempDir, Scratch) {
        let tmp = TempDir::new(name);
        let directory = ScratchFile::open_directory(&tmp.0).unwrap();
        (tmp, Scratch::beside(directory.into()))
    }

    /// Scratch space in a directory of its own, whose blocks have `size`
    /// bytes.
    fn scratch_in_blocks(name: &str, size: u64) -> (TempDir, Scratch) {
        let (tmp, scratch) = scratch(name);
        (tmp, scratch.with_block_size(size))
    }

    /// A hash of the keys that a test chooses, see [`KeyHash`]: the same for
    /// the same seed in every run, and bent for a share of the keys, which
    /// then belong into the first page of every level or into its last one.
    /// So their pages and those behind them fill up and pass groups on, as
    /// random hashes hardly ever make them do, and the last split of a round
    /// adds several pages.
    #[derive(Clone, Copy, Debug)]
    pub(super) struct ChosenHash {
        seed: u64,
        /// The percent of the keys that belong into the first page.
        first: u64,
        /// The percent of the keys that belong into the last page.
        last: u64,
    }

    impl ChosenHash {
        /// The bits of a hash that pick the page, more than any level has.
        const PAGE_BITS: u64 = (1 << 40) - 1;

        pub(super) fn hash(&self, key: &[u8]) -> u64 {
            let hash = key.chunks(8).fold(self.seed, |hash, chunk| {
                let mut word = [0; 8];
                word[..chunk.len()].copy_from_slice(chunk);
                Numbers(hash ^ u64::from_le_bytes(word)).next()
            });
            // The high bits say whether the key is bent, the low ones are its
            // page.
            let share = (hash >> 32) % 100;
            if share < self.first {
                hash & !ChosenHash::PAGE_BITS
            } else if share < self.first + self.last {
                hash | ChosenHash::PAGE_BITS
            } else {
                hash
            }
        }
    }

    /// The hash `seed` makes, with `first` and `last` percent of the keys
    /// bent into the first and into the last page of every level.
    fn chosen(seed: u64, first: u64, last: u64) -> KeyHash {
        KeyHash {
            random: RandomState::new(),
            chosen: Some(ChosenHash { seed, first, last }),
        }
    }

    /// How often the splits of a table took a way that keys with random
    /// hashes hardly ever make them take.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub(super) struct SplitShapes {
        /// Splits that added more than one page.
        added: u64,
    }

    impl SplitShapes {
        /// Counts a split that added `pages` pages.
        pub(super) fn saw(&mut self, pages: u64) {
            self.added += u64::from(pages > 1);
        }
    }

    /// Where the byte `at` of `bytes`, whose blocks are those of `scratch`,
    /// is in the scratch file.
    fn in_file(scratch: &Scratch, bytes: &InBlocks, at: u64) -> u64 {
        let size = scratch.block_size();
        let block = &bytes.blocks[usize::try_from(at / size).unwrap()];
        block.number() * size + at % size
    }

    /// How many blocks of the scratch space `table` has: those of its
    /// pages, of its names and of a move to disk that goes on.
    fn blocks_of(table: &HardlinkTable) -> u64 {
        let pages = match &table.store {
            Store::Disk(disk) => disk.file.bytes.blocks.len(),
            Store::Memory(_) => 0,
        };
        let names = match &table.names {
            Names::Disk { bytes, .. } => bytes.blocks.len(),
            Names::Memory(_) => 0,
        };
        let moving = match &table.growth {
            Growth::Moving { pages, names, .. } => pages.bytes.blocks.len() + names.blocks.len(),
            Growth::None => 0,
        };
        (pages + names + moving) as u64
    }

    /// A table that leaves memory and splits its pages after a few groups,
    /// and that holds few of its pages in memory then.
    fn small() -> HardlinkTable {
        HardlinkTable::with_limits(TableLimits {
            memory: 8 * PAGE_SIZE,
            first_pages: 1,
            cached_pages: 3,
        })
    }

    /// The key of the inode `inode` of a file system a test makes up.
    fn walked(inode: u64) -> GroupKey {
        GroupKey::Walked(Identity {
            mount: MountId::Unique(7),
            device: DeviceNumber { major: 8, minor: 1 },
            inode,
            subvolume: None,
        })
    }

    /// The status of a regular file with two names.
    fn status() -> Status {
        let time = Timestamp {
            seconds: 1_700_000_000,
            nanoseconds: 123_456_789,
        };
        Status {
            identity: Identity {
                mount: MountId::Unique(7),
                device: DeviceNumber { major: 8, minor: 1 },
                inode: 2,
                subvolume: None,
            },
            file_type: FileType::RegularFile,
            mode: Mode::from_bits_truncate(0o644),
            nlink: 2,
            uid: 3,
            gid: 4,
            size: 5,
            mtime: time,
            ctime: time,
            btime: Some(time),
            rdev: DeviceNumber { major: 0, minor: 0 },
        }
    }

    /// What a regular file of the size `size` with the data `data` has to
    /// be alike in with its other names.
    fn likeness(size: u64, data: &[u8]) -> Likeness {
        let mut status = status();
        status.size = size;
        let mut object = FileObject::new(name("file"));
        object.set_size(Some(size));
        Likeness::walked(Seen::from_status(&status), Some(Sha256::digest(data)), &object)
    }

    /// How many pages `table` split so far: all of every level before, from
    /// its first pages on, and those of the round that goes on.
    fn splits_made(table: &HardlinkTable) -> u64 {
        match table.level {
            0 => 0,
            level => level - table.limits.first_pages + table.split,
        }
    }

    /// Checks every page of `table` and every group in it: each group is
    /// found from the page its key belongs into, every page it passes on
    /// the way there is marked, a page that is marked is full, a page is
    /// marked only where a group passes it, and no key is there twice. The
    /// level and the round are what they can be as well. The blocks of
    /// `scratch` that are in use are those of the table, which has all it
    /// needs for its pages and its names.
    fn check_table(table: &mut HardlinkTable, scratch: &mut Scratch) {
        let pages = table.store.pages();
        if pages > 0 {
            assert!(table.level.is_power_of_two(), "{}", table.level);
            assert!(
                table.split < table.level && table.level + table.split <= pages,
                "{:?}",
                table
            );
            assert!(table.split == 0 || table.round.is_some(), "{:?}", table);
        }
        // The pages as the table has them: in memory, or in blocks of the
        // scratch file, its cache and beside it.
        let all: Vec<Vec<u8>> = (0..pages)
            .map(|number| table.store.page(scratch, number).unwrap().to_vec())
            .collect();
        let mut keys = HashSet::new();
        let mut passed = vec![false; all.len()];
        for (number, page) in (0..pages).zip(&all) {
            for index in 0..Page::count(page).unwrap() {
                let slot = Page::slot(page, index);
                Group::unpack(slot).unwrap();
                let key: [u8; KEY_SIZE] = slot[..KEY_SIZE].try_into().unwrap();
                assert!(keys.insert(key), "{:?} twice", GroupKey::unpack(&key));
                let home = table.home(&key);
                assert!(
                    home <= number,
                    "{:?} in page {}, home {}",
                    GroupKey::unpack(&key),
                    number,
                    home
                );
                for on_the_way in home..number {
                    passed[on_the_way as usize] = true;
                }
                assert_eq!(table.find(scratch, &key).unwrap(), Some((number, index)));
            }
        }
        for (number, page) in all.iter().enumerate() {
            let (count, overflowed) = Page::state(page).unwrap();
            assert_eq!(overflowed, passed[number], "page {}", number);
            assert!(!overflowed || count == SLOTS, "page {}", number);
        }
        assert_eq!(keys.len() as u64, table.groups);
        assert_eq!(scratch.blocks_in_use(), blocks_of(table));
        let size = scratch.block_size();
        if let Store::Disk(disk) = &table.store {
            assert!(PageFile::offset(disk.file.held()) <= disk.file.bytes.blocks.len() as u64 * size);
        }
        if let Names::Disk { bytes, written, .. } = &table.names {
            assert!(*written <= bytes.blocks.len() as u64 * size);
        }
    }

    /// What [`check_table`] checks holds after every split and after every
    /// group that goes in, from a table of one page on: in memory, on disk
    /// with few of its pages in memory and on disk with all of them, in
    /// blocks of a page and in blocks that pages cross. That holds with
    /// random hashes, and with hashes that bend a share of the keys, see
    /// [`ChosenHash`], so that splits add several pages as well.
    #[test]
    fn whole_after_every_change() {
        /// How many groups each table gets: it splits pages in six rounds.
        const GROUPS: u64 = 700;
        let in_memory = TableLimits {
            memory: usize::MAX,
            first_pages: 1,
            cached_pages: 3,
        };
        // More places in memory than the table gets pages.
        let every_page_in_memory = TableLimits {
            memory: 1,
            first_pages: 1,
            cached_pages: CACHED_PAGES,
        };
        let configurations = [
            (in_memory, PAGE_SIZE as u64, false),
            (small().limits, PAGE_SIZE as u64, true),
            (every_page_in_memory, 1000, true),
        ];
        for (index, (limits, block_size, on_disk, bent)) in configurations
            .into_iter()
            .flat_map(|(limits, block_size, on_disk)| [false, true].map(|bent| (limits, block_size, on_disk, bent)))
            .enumerate()
        {
            let (_tmp, mut scratch) = scratch_in_blocks("hardlink-whole", block_size);
            let mut table = HardlinkTable::with_limits(limits);
            if bent {
                table.hasher = chosen(index as u64, 25, 25);
            }
            let likeness = likeness(1, b"1");
            for index in 0..GROUPS {
                // Room is made a split at a time, with the smallest budget.
                while !table.make_room(&mut scratch, 1).unwrap() {
                    check_table(&mut table, &mut scratch);
                }
                check_table(&mut table, &mut scratch);
                let key = match index % 3 {
                    0 => GroupKey::Given(NonZeroU64::new(index + 1).unwrap()),
                    _ => walked(index),
                };
                let noted = table.note(&mut scratch, &key, &name("n"), &likeness).unwrap();
                assert_eq!(noted, Noted::First);
                check_table(&mut table, &mut scratch);
            }
            assert_eq!(matches!(table.store, Store::Disk(_)), on_disk);
            assert!(table.level >= 64, "{}", table.level);
            assert!(!bent || table.shapes.added > 0, "{:?}", table.shapes);
            // Every block goes back, and the file is emptied.
            table.give_back(&mut scratch);
            assert_eq!(scratch.blocks_in_use(), 0);
            assert_eq!(
                scratch.blocks_file().map_or(0, |file| file.metadata().unwrap().len()),
                0
            );
        }
    }

    /// Numbers that look random, the same ones for the same seed: the
    /// splitmix64 sequence.
    struct Numbers(u64);

    impl Numbers {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut mixed = self.0;
            mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            mixed ^ (mixed >> 31)
        }

        /// A number below `bound`, which is not 0.
        fn below(&mut self, bound: u64) -> u64 {
            self.next() % bound
        }
    }

    /// What a table of hard links answers, kept in a map instead: the first
    /// name and the likeness of every group, and its token once it has one.
    #[derive(Default)]
    struct Model {
        groups: HashMap<GroupKey, (NameBuf, Likeness, Option<NonZeroU64>)>,
        tokens: u64,
    }

    impl Model {
        /// What [`HardlinkTable::note`] answers.
        fn note(&mut self, key: &GroupKey, name: &Name, likeness: &Likeness) -> Noted {
            match self.groups.get(key) {
                None => {
                    self.groups.insert(*key, (name.to_owned(), *likeness, None));
                    Noted::First
                }
                Some((_, first, _)) if first.same_file(likeness) => Noted::Again,
                Some((first, _, _)) => Noted::Differs(first.clone()),
            }
        }

        /// What [`HardlinkTable::token`] answers for a group that is there.
        fn token(&mut self, key: &GroupKey) -> NonZeroU64 {
            let tokens = &mut self.tokens;
            let (_, _, token) = self.groups.get_mut(key).unwrap();
            *token.get_or_insert_with(|| {
                *tokens += 1;
                NonZeroU64::new(*tokens).unwrap()
            })
        }
    }

    /// One of the things a test does to a table, which a model does as well.
    #[derive(Clone, Debug)]
    enum Operation {
        Note(GroupKey, NameBuf, Likeness),
        Token(GroupKey),
    }

    /// The operations of a run that `numbers` makes up: `count` names and
    /// tokens in any order, of keys from `keys` there are. Keys come again,
    /// of the same file and of another one, a first name comes again, and
    /// the keys of the tokens of a caller mix with those of files of trees.
    /// Names are up to 2000 bytes long, so that they fill their scratch file
    /// as well. Then every group is asked for its token, in an order of its
    /// own.
    fn operations(numbers: &mut Numbers, count: u64, keys: u64) -> Vec<Operation> {
        let walked_files = [likeness(1, b"1"), likeness(1, b"2"), likeness(2, b"1")];
        let mut other = FileObject::new(name("a"));
        other.set_size(Some(5));
        let given_files = [Likeness::given(&FileObject::new(name("a"))), Likeness::given(&other)];
        let mut noted = Vec::new();
        let mut seen = HashSet::new();
        let mut done = Vec::new();
        for _ in 0..count {
            let number = numbers.below(keys);
            let key = match number % 4 {
                0 => GroupKey::Given(NonZeroU64::new(number + 1).unwrap()),
                _ => walked(number),
            };
            if numbers.below(5) == 0 && seen.contains(&key) {
                done.push(Operation::Token(key));
                continue;
            }
            // One of three names of the key, and mostly the same file.
            let first = name(&format!(
                "{}/{}-{}",
                "d".repeat((number % 50) as usize * 40 + 1),
                number,
                numbers.below(3)
            ));
            let file = match numbers.below(4) {
                0 => 1 + numbers.below(2) as usize,
                _ => 0,
            };
            let likeness = match key {
                GroupKey::Given(_) => given_files[file.min(1)],
                GroupKey::Walked(_) => walked_files[file],
            };
            if seen.insert(key) {
                noted.push(key);
            }
            done.push(Operation::Note(key, first, likeness));
        }
        // The tokens of every group, in an order of their own.
        for index in (1..noted.len()).rev() {
            noted.swap(index, numbers.below(index as u64 + 1) as usize);
        }
        done.extend(noted.into_iter().map(Operation::Token));
        done
    }

    /// What a table or a model answers to an [`Operation`].
    #[derive(Debug, PartialEq, Eq)]
    enum Answer {
        Noted(Noted),
        Token(NonZeroU64),
    }

    /// Does `operation` to `table`, and returns what it answered.
    fn apply(table: &mut HardlinkTable, scratch: &mut Scratch, operation: &Operation) -> io::Result<Answer> {
        Ok(match operation {
            Operation::Note(key, first, likeness) => Answer::Noted(table.note(scratch, key, first, likeness)?),
            Operation::Token(key) => Answer::Token(table.token(scratch, key)?),
        })
    }

    /// What a model answers to every one of `operations`.
    fn answers(operations: &[Operation]) -> Vec<Answer> {
        let mut model = Model::default();
        operations
            .iter()
            .map(|operation| match operation {
                Operation::Note(key, first, likeness) => Answer::Noted(model.note(key, first, likeness)),
                Operation::Token(key) => Answer::Token(model.token(key)),
            })
            .collect()
    }

    /// A table answers as a model of it does to every name and every
    /// token, in memory and on disk with one to three of its pages in
    /// memory, in blocks of a page, of 1 MiB and of sizes that pages and
    /// names cross, for many orders of names and tokens that seeds make up.
    /// The tables of the last seeds bend the hashes of a share of the keys,
    /// see [`ChosenHash`], so that splits add several pages as well.
    #[test]
    fn answers_as_a_model_does() {
        /// How many runs there are, each with a seed of its own.
        const SEEDS: u64 = 30;
        /// The first seed whose table bends the hashes.
        const BENT: u64 = 24;
        let mut shapes = SplitShapes::default();
        for seed in 0..SEEDS {
            let mut numbers = Numbers(seed);
            let block_size = [PAGE_SIZE as u64, 1 << 20, 100, 5000][(seed % 4) as usize];
            let (_tmp, mut scratch) = scratch_in_blocks("hardlink-model", block_size);
            let mut table = HardlinkTable::with_limits(TableLimits {
                memory: [usize::MAX, 8 * PAGE_SIZE, 1][(seed % 3) as usize],
                first_pages: 1,
                cached_pages: 1 + (seed / 3 % 3) as usize,
            });
            let bent = seed >= BENT;
            if bent {
                table.hasher = chosen(seed, 20, 20);
            }
            let operations = operations(&mut numbers, 2000, 1500);
            for ((index, operation), expected) in operations.iter().enumerate().zip(answers(&operations)) {
                let answered = apply(&mut table, &mut scratch, operation).unwrap();
                assert_eq!(answered, expected, "seed {} at {}", seed, index);
            }
            check_table(&mut table, &mut scratch);
            if bent {
                shapes.added += table.shapes.added;
            }
            table.give_back(&mut scratch);
            assert_eq!(scratch.blocks_in_use(), 0);
        }
        assert!(shapes.added > 0, "{:?}", shapes);
    }

    /// What `table` holds, read past its cache from the blocks of
    /// `scratch`: where its pages are, every page and every first name as
    /// the table has them, and its level, its round and its counts. Two
    /// tables that hold the same have the same state.
    fn state(table: &HardlinkTable, scratch: &Scratch) -> Sha256 {
        let mut hash = Sha256Context::new();
        let numbers = [
            u64::from(matches!(table.store, Store::Disk(_))),
            table.level,
            table.split,
            table.round.unwrap_or(u64::MAX),
            table.groups,
            table.tokens,
        ];
        for number in numbers {
            hash.update(&number.to_le_bytes());
        }
        match &table.store {
            Store::Memory(pages) => hash.update(pages),
            Store::Disk(disk) => {
                let mut page = vec![0; PAGE_SIZE];
                for number in 0..disk.file.held() {
                    let place = disk.place_of(number);
                    if let Some(index) = disk.waiting_at(number) {
                        hash.update(&disk.waiting[index].1);
                    } else if disk.numbers[place] == number {
                        hash.update(&disk.cache[place * PAGE_SIZE..(place + 1) * PAGE_SIZE]);
                    } else {
                        disk.file
                            .bytes
                            .read(scratch, PageFile::offset(number), &mut page)
                            .unwrap();
                        hash.update(&page);
                    }
                }
            }
        }
        match &table.names {
            Names::Memory(names) => hash.update(names),
            Names::Disk {
                bytes,
                written,
                pending,
            } => {
                let mut names = vec![0; usize::try_from(*written).unwrap()];
                bytes.read(scratch, 0, &mut names).unwrap();
                hash.update(&names);
                hash.update(pending);
            }
        }
        hash.finish()
    }

    /// How a run drives a table through its operations.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Driver {
        /// Room for every name is made first with the smallest budget, a
        /// split or a page of a move at a time, as the listing does.
        Steps,
        /// A name makes all the room it needs itself, which is room for a
        /// group that is new.
        Notes,
        /// Room is made as with [`Driver::Steps`], but only for the names
        /// that make a new group. So the table splits its pages where it
        /// does with [`Driver::Notes`], and the states between two splits
        /// can be noted.
        FirstSteps,
    }

    /// What a run of [`Workload::run`] came to.
    #[derive(Debug, Default)]
    struct Ran {
        /// What the table answered to every operation.
        answers: Vec<Answer>,
        /// How many calls of the scratch file of each kind, in the order of
        /// [`Call::ALL`], the run made before each operation.
        starts: Vec<[u64; 5]>,
        /// How many calls of the scratch file of each kind the run made: the
        /// creates, reads and writes of its operations, and those of the
        /// table's giving back of its blocks at the end as well, where they
        /// are the last ones out: the emptying of the file, and no punch.
        made: [u64; 5],
        /// The states of the table before the calls of the one operation the
        /// run was asked to note them for, by whether the table was on disk
        /// and how many pages it split, see [`state`].
        states: HashMap<(bool, u64), Sha256>,
        /// Whether a call of the table failed.
        failed: bool,
        /// The ways the splits of the run took.
        shapes: SplitShapes,
    }

    /// Operations, and what the tables they run on are like.
    struct Workload<'a> {
        /// What the directories of the scratch files of the tables are
        /// named for.
        test: &'a str,
        limits: TableLimits,
        /// How many bytes a block of the scratch file has.
        block_size: u64,
        /// What hashes the keys of every table, the same for all, so that
        /// runs make the same calls in the same order.
        hash: KeyHash,
        operations: Vec<Operation>,
        /// What the model answers to the operations.
        answers: Vec<Answer>,
    }

    impl Workload<'_> {
        /// The operations `operations` on tables with the limits `limits`
        /// and the hash `hash`, whose scratch files are in directories named
        /// for `test` and have blocks of `block_size` bytes.
        fn new(
            test: &str,
            limits: TableLimits,
            block_size: u64,
            hash: KeyHash,
            operations: Vec<Operation>,
        ) -> Workload<'_> {
            Workload {
                test,
                limits,
                block_size,
                hash,
                answers: answers(&operations),
                operations,
            }
        }

        /// Runs the operations on a table, as `driver` says, and gives the
        /// table up at the end, which gives every block back, after which
        /// the file is empty. The states of the table before every call for
        /// the operation `noting` are noted.
        ///
        /// Where `failing` names a call of the scratch file of the run, by
        /// its kind and how many of its kind there were up to it, that call
        /// fails with the errno it gives. Where the call is one of the table,
        /// the error has to come back from it, the table has to be whole,
        /// and its state has to be the one `reference` noted before that
        /// call or before the split that failed. After that the call is made
        /// again. An emptying of the file that fails as the table gives its
        /// blocks back fails nothing: they go back one at a time then, each
        /// punched, and the emptying is tried again at the last one.
        fn run(
            &self,
            driver: Driver,
            failing: Option<(Call, u64, Errno)>,
            reference: Option<&Ran>,
            noting: Option<usize>,
        ) -> Ran {
            let (_tmp, mut scratch) = scratch_in_blocks(self.test, self.block_size);
            let mut table = HardlinkTable::with_limits(self.limits);
            table.hasher = self.hash.clone();
            let mut ran = Ran::default();
            let faults = Faults::new();
            if let Some((call, nth, errno)) = failing {
                faults.fail(call, nth, errno);
            }
            for (index, operation) in self.operations.iter().enumerate() {
                ran.starts.push(Call::ALL.map(|call| faults.calls(call)));
                let new = self.answers[index] == Answer::Noted(Noted::First);
                let mut room = match operation {
                    Operation::Note(..) => driver == Driver::Notes || (driver == Driver::FirstSteps && !new),
                    Operation::Token(_) => true,
                };
                let answer = loop {
                    if noting == Some(index) {
                        let now = state(&table, &scratch);
                        let at = (matches!(table.store, Store::Disk(_)), splits_made(&table));
                        assert_eq!(*ran.states.entry(at).or_insert(now), now, "{:?}", at);
                    }
                    let result = if room {
                        apply(&mut table, &mut scratch, operation).map(Some)
                    } else {
                        table.make_room(&mut scratch, 1).map(|done| {
                            room = done;
                            None
                        })
                    };
                    let e = match result {
                        Ok(Some(answer)) => break answer,
                        Ok(None) => continue,
                        Err(e) => e,
                    };
                    let errno = failing.map(|(_, _, errno)| errno.raw_os_error());
                    assert!(errno.is_some() && !ran.failed, "at {}: {}", index, e);
                    assert_eq!(e.raw_os_error(), errno, "at {}: {}", index, e);
                    ran.failed = true;
                    if let Some(reference) = reference {
                        let at = (matches!(table.store, Store::Disk(_)), splits_made(&table));
                        let state = state(&table, &scratch);
                        assert_eq!(reference.states.get(&at), Some(&state), "at {} {:?}: {}", index, at, e);
                    }
                    check_table(&mut table, &mut scratch);
                };
                ran.answers.push(answer);
            }
            let operations = Call::ALL.map(|call| faults.calls(call));
            check_table(&mut table, &mut scratch);
            ran.shapes = table.shapes;
            table.give_back(&mut scratch);
            let end = Call::ALL.map(|call| faults.calls(call));
            ran.made = [operations[0], operations[1], operations[2], end[3], end[4]];
            assert_eq!(faults.failed(), failing.is_some(), "{:?}", failing);
            // Every block is back, and the file is empty but where the
            // emptying failed.
            assert_eq!(scratch.blocks_in_use(), 0);
            let len = scratch.blocks_file().map_or(0, |file| file.metadata().unwrap().len());
            let truncated = !matches!(failing, Some((Call::Truncate, ..)));
            assert!(len == 0 || !truncated, "{} {:?}", len, failing);
            ran
        }

        /// Fails the call `nth` of the kind `call` of a run as `driver`
        /// drives it, where `ran` is such a run without a failure, and
        /// checks what [`Workload::run`] checks. `noted` keeps the states
        /// that runs noted for an operation, for the next failure in it.
        fn fail_at(&self, driver: Driver, ran: &Ran, call: Call, nth: u64, noted: &mut HashMap<usize, Ran>) {
            let errno = [Errno::IO, Errno::NOSPC, Errno::FBIG][(nth % 3) as usize];
            // The operation a create, a read or a write is made for, and the
            // states of the table before its calls, or between its splits,
            // where the table splits as it does in this run. The punches and
            // the emptying come where the table gives its blocks back.
            let reference = match call {
                Call::Create | Call::Read | Call::Write => {
                    let operation = ran.starts.partition_point(|starts| starts[call as usize] < nth) - 1;
                    let stepping = match driver {
                        Driver::Notes => Driver::FirstSteps,
                        _ => driver,
                    };
                    let states = noted
                        .entry(operation)
                        .or_insert_with(|| self.run(stepping, None, None, Some(operation)));
                    Some(&*states)
                }
                Call::Punch | Call::Truncate => None,
            };
            let failed = self.run(driver, Some((call, nth, errno)), reference, None);
            // The table fails the call it made, and nothing fails where a
            // punch or the emptying does.
            assert_eq!(
                failed.failed,
                matches!(call, Call::Create | Call::Read | Call::Write),
                "{:?} {:?} {}",
                driver,
                call,
                nth
            );
            assert!(failed.answers == self.answers, "{:?} {:?} {}", driver, call, nth);
        }
    }

    /// A call of the scratch file that fails, at any point, fails the call
    /// of the table that made it with its error, and leaves the table whole
    /// and as it was before that call, or before the split that failed,
    /// with the splits before it. Made again, the call goes through, and the
    /// table answers every operation of the run as it does without the
    /// failure, and as the model does. An emptying of the file that fails,
    /// as the table gives its blocks back, fails nothing: they go back one at
    /// a time then. The tables start with a page, move to disk at once and
    /// split pages in four rounds there, with one to three pages in memory,
    /// in blocks of a page, of 1 MiB and of sizes that pages and names
    /// cross. For one seed every call of the run fails once, for both
    /// drivers. For more seeds some do. The last seed bends the hashes of a
    /// share of the keys, see [`ChosenHash`], so that splits add several
    /// pages, and every call of its run fails once as well.
    #[test]
    fn failures_everywhere() {
        /// How many seeds there are.
        const SEEDS: u64 = 5;
        /// How many calls fail for a seed but the first and the last.
        const SAMPLES: u64 = 60;
        let mut failures = 0;
        for seed in 0..SEEDS {
            let mut numbers = Numbers(seed);
            let bent = seed == SEEDS - 1;
            let limits = TableLimits {
                memory: 1,
                first_pages: 1,
                cached_pages: 1 + (seed % 3) as usize,
            };
            let block_size = [PAGE_SIZE as u64, 3000, 1 << 20, 100, PAGE_SIZE as u64][seed as usize];
            let (hash, count, keys) = match bent {
                false => (chosen(seed, 0, 0), 250, 300),
                true => (chosen(seed, 30, 45), 200, 120),
            };
            let workload = Workload::new(
                "hardlink-everywhere",
                limits,
                block_size,
                hash,
                operations(&mut numbers, count, keys),
            );
            for driver in [Driver::Steps, Driver::Notes] {
                let ran = workload.run(driver, None, None, None);
                assert!(ran.answers == workload.answers, "{}", seed);
                // Every kind of call but a punch: the table's blocks are the
                // last ones out at the end, and the file is emptied at once.
                let [creates, reads, writes, punches, truncates] = ran.made;
                assert!(!ran.failed && creates * reads * writes > 0, "{:?}", ran.made);
                assert_eq!((punches, truncates), (0, 1));
                assert!(!bent || ran.shapes.added > 0, "{:?}", ran.shapes);
                let points: Vec<(Call, u64)> = match seed == 0 || bent {
                    true => Call::ALL
                        .iter()
                        .flat_map(|&call| (1..=ran.made[call as usize]).map(move |nth| (call, nth)))
                        .collect(),
                    false => {
                        // The kinds of call the run made.
                        let made: Vec<Call> = Call::ALL
                            .into_iter()
                            .filter(|&call| ran.made[call as usize] > 0)
                            .collect();
                        (0..SAMPLES)
                            .map(|_| {
                                let call = made[numbers.below(made.len() as u64) as usize];
                                (call, 1 + numbers.below(ran.made[call as usize]))
                            })
                            .collect()
                    }
                };
                let mut noted = HashMap::new();
                for (call, nth) in points {
                    workload.fail_at(driver, &ran, call, nth, &mut noted);
                    failures += 1;
                }
            }
        }
        eprintln!("failures_everywhere: {} calls failed", failures);
    }

    /// A group that comes while a round goes on splits two pages before it
    /// goes in, and no more. So a name reads and writes a few pages, however
    /// large the table is: 64 at most, while the last round splits 2048
    /// pages. That holds with one page in memory, with a few and with
    /// many. A block of the scratch file holds a page here, so the pages
    /// are in thousands of blocks in the end, where the table is whole and
    /// every group gets its token.
    #[test]
    fn notes_stay_within_two_splits() {
        /// The level the table grows to.
        const LEVEL: u64 = 4096;
        /// How many pages a name reads and writes at most.
        const MOST: u64 = 64;
        for cached_pages in [1, 3, CACHED_PAGES] {
            let (_tmp, mut scratch) = scratch_in_blocks("hardlink-bounded", PAGE_SIZE as u64);
            let mut table = HardlinkTable::with_limits(TableLimits {
                memory: 1,
                first_pages: 1,
                cached_pages,
            });
            let likeness = likeness(1, b"1");
            let (mut most, mut in_rounds, mut inode) = (0, 0, 0);
            while table.level < LEVEL {
                let (splits, transfers) = (splits_made(&table), table.store.transfers());
                let in_round = table.round.is_some() || table.is_full();
                table.note(&mut scratch, &walked(inode), &name("n"), &likeness).unwrap();
                inode += 1;
                let splits = splits_made(&table) - splits;
                assert!(splits <= PACE, "{} splits for one name", splits);
                if in_round {
                    most = most.max(table.store.transfers() - transfers);
                    in_rounds += 1;
                }
            }
            assert!(most <= MOST, "{} pages for one name, {} in memory", most, cached_pages);
            assert!(in_rounds >= LEVEL / 4, "{}", in_rounds);
            check_table(&mut table, &mut scratch);
            let blocks = scratch.blocks_in_use();
            assert!(blocks >= LEVEL, "{} blocks", blocks);
            for index in 0..inode {
                assert_eq!(table.token(&mut scratch, &walked(index)).unwrap().get(), index + 1);
            }
            eprintln!(
                "notes_stay_within_two_splits: {} pages in memory, {} names in rounds, {} pages at most, {} blocks",
                cached_pages, in_rounds, most, blocks
            );
        }
    }

    /// The variable that tells [`soak`] for how many seconds to run.
    const SOAK: &str = "UAPI16_TEST_HARDLINK_SOAK";

    /// The variable that tells [`soak`] the seed to begin with.
    const SOAK_SEED: &str = "UAPI16_TEST_HARDLINK_SOAK_SEED";

    /// Runs made-up operations on tables with made-up limits, blocks and
    /// hashes, one seed after the other, for as many seconds as [`SOAK`]
    /// says, and one seed at least: each against the model, and again with
    /// a call of the scratch file that fails, as [`failures_everywhere`]
    /// does. A seed makes all of its run again, so one that fails runs again
    /// alone with [`SOAK_SEED`] and 0 seconds.
    #[test]
    #[ignore = "runs for as long as UAPI16_TEST_HARDLINK_SOAK says"]
    fn soak() {
        let Some(seconds) = env::var(SOAK).ok().and_then(|seconds| seconds.parse::<u64>().ok()) else {
            eprintln!("skipping: {} says for how many seconds to run", SOAK);
            return;
        };
        let started = Instant::now();
        // Seeds of their own for every soak, which the line at the end
        // names, unless one is given.
        let first = match env::var(SOAK_SEED) {
            Ok(seed) => seed.parse::<u64>().unwrap(),
            Err(_) => RandomState::new().hash_one(0_u64),
        };
        let (mut seed, mut failures, mut largest) = (first, 0, 0);
        loop {
            let mut numbers = Numbers(seed);
            let limits = TableLimits {
                memory: [usize::MAX, 8 * PAGE_SIZE, 1][numbers.below(3) as usize],
                first_pages: [1, 2, 16][numbers.below(3) as usize],
                cached_pages: [1, 2, 3, 251][numbers.below(4) as usize],
            };
            let block_size = [64, 100, 3000, PAGE_SIZE as u64, 5000, 1 << 20][numbers.below(6) as usize];
            // Most hashes spread the keys, and some bend a share of them.
            let (bent_first, bent_last) = [(0, 0), (0, 0), (20, 0), (0, 20), (15, 15)][numbers.below(5) as usize];
            let hash = chosen(seed, bent_first, bent_last);
            let (count, keys) = (100 + numbers.below(3000), 50 + numbers.below(2000));
            let operations = operations(&mut numbers, count, keys);
            let workload = Workload::new("hardlink-soak", limits, block_size, hash, operations);
            let driver = [Driver::Steps, Driver::Notes, Driver::FirstSteps][numbers.below(3) as usize];
            let ran = workload.run(driver, None, None, None);
            assert!(ran.answers == workload.answers, "seed {}", seed);
            let call = Call::ALL[numbers.below(5) as usize];
            if ran.made[call as usize] > 0 {
                let nth = 1 + numbers.below(ran.made[call as usize]);
                workload.fail_at(driver, &ran, call, nth, &mut HashMap::new());
                failures += 1;
            }
            largest = largest.max(count);
            seed = seed.wrapping_add(1);
            if started.elapsed().as_secs() >= seconds {
                break;
            }
        }
        println!(
            "soak: {} seeds from {}, {} s, {} calls failed, up to {} operations a run",
            seed.wrapping_sub(first),
            first,
            started.elapsed().as_secs(),
            failures,
            largest
        );
    }

    /// A key is in the table as it comes back from it, and no two keys
    /// are there the same way. Bytes that are no key are refused.
    #[test]
    fn keys() {
        let identity = |mount, inode, subvolume| Identity {
            mount,
            device: DeviceNumber { major: 8, minor: 1 },
            inode,
            subvolume,
        };
        let keys = [
            GroupKey::Walked(identity(MountId::Unique(5), 5, None)),
            GroupKey::Walked(identity(MountId::Reusable(5), 5, None)),
            GroupKey::Walked(identity(MountId::Unique(5), 5, Some(0))),
            GroupKey::Walked(identity(MountId::Unique(5), 5, Some(5))),
            GroupKey::Walked(identity(MountId::Unique(5), 6, None)),
            GroupKey::Walked(identity(MountId::Unique(6), 5, None)),
            GroupKey::Walked(identity(MountId::Unique(u64::MAX), u64::MAX, Some(u64::MAX))),
            GroupKey::Given(NonZeroU64::new(5).unwrap()),
            GroupKey::Given(NonZeroU64::MAX),
        ];
        let mut device = identity(MountId::Unique(5), 5, None);
        device.device.minor = 2;
        let packed: Vec<_> = keys
            .iter()
            .chain([&GroupKey::Walked(device)])
            .map(GroupKey::pack)
            .collect();
        for (key, packed) in keys.iter().zip(&packed) {
            assert_eq!(GroupKey::unpack(packed).unwrap(), *key);
            assert_ne!(packed[0], 0);
        }
        for (index, one) in packed.iter().enumerate() {
            assert!(!packed[..index].contains(one), "{:?}", one);
        }
        let mut no_kind = packed[0];
        no_kind[0] = 0;
        let mut unknown_kind = packed[0];
        unknown_kind[0] = 9;
        let mut subvolume = packed[0];
        subvolume[1] = 2;
        let mut no_token = packed[7];
        no_token[8..16].fill(0);
        for bytes in [no_kind, unknown_kind, subvolume, no_token] {
            assert_eq!(GroupKey::unpack(&bytes).unwrap_err().kind(), io::ErrorKind::InvalidData);
        }
    }

    /// What a file has to be alike in with its other names is in the table
    /// as it comes back from it. Bytes that are none are refused.
    #[test]
    fn likenesses() {
        let mut other = status();
        other.btime = None;
        other.file_type = FileType::Symlink;
        other.mtime.seconds = -5;
        other.rdev = DeviceNumber {
            major: u32::MAX,
            minor: 7,
        };
        other.mode = Mode::from_bits_truncate(0o7777);
        let object = FileObject::new(name("a"));
        let all = [
            likeness(5, b"hello"),
            Likeness::walked(Seen::from_status(&other), None, &object),
            Likeness::walked(Seen::from_status(&status()), None, &object),
            Likeness::given(&object),
        ];
        for likeness in &all {
            let mut bytes = [0xff; LIKENESS_SIZE];
            likeness.pack(&mut bytes);
            assert_eq!(Likeness::unpack(&bytes).unwrap(), *likeness);
        }
        // Marks nobody has, a type of file there is none of, a mode with
        // more than its twelve bits, and a birth time that is not there
        // and is not zero.
        let mut bytes = [0; LIKENESS_SIZE];
        all[0].pack(&mut bytes);
        let mut without_btime = [0; LIKENESS_SIZE];
        all[1].pack(&mut without_btime);
        let changed = [
            (bytes, 0, 0x80),
            (bytes, 0, 0x04),
            (bytes, 1, 0x02),
            (bytes, 2, 8),
            (bytes, 4, 0x10),
        ];
        for (mut bytes, at, bits) in
            changed
                .into_iter()
                .chain([(without_btime, LIKENESS_SIZE - 2 * Sha256::SIZE - 1, 1)])
        {
            bytes[at] |= bits;
            assert_eq!(
                Likeness::unpack(&bytes).unwrap_err().kind(),
                io::ErrorKind::InvalidData,
                "{}",
                at
            );
        }
        // What statx() says of a file alone comes back the same way.
        for status in [status(), other] {
            let seen = Seen::from_status(&status);
            let mut bytes = [0xff; SEEN_SIZE];
            seen.pack(&mut bytes);
            assert_eq!(Seen::unpack(&bytes).unwrap(), seen);
        }
    }

    /// The names of one inode show the same file if statx() says the same
    /// of it, but for the change time and for a birth time only one of
    /// them has, if the fields its file objects have to agree in are the
    /// same, and if its data is, where both have a hash of it.
    #[test]
    fn what_shows_the_same_file() {
        let before = status();
        let object = FileObject::new(name("file"));
        let hash = Some(Sha256::digest(b"data"));
        let first = Likeness::walked(Seen::from_status(&before), hash, &object);
        assert!(first.same_file(&first));
        type Change = fn(&mut Status);
        let changes: [(&str, Change, bool); 13] = [
            ("type", |s| s.file_type = FileType::Fifo, false),
            ("mode", |s| s.mode = Mode::from_bits_truncate(0o600), false),
            ("uid", |s| s.uid ^= 1, false),
            ("gid", |s| s.gid ^= 1, false),
            ("rdev", |s| s.rdev.minor ^= 1, false),
            ("size", |s| s.size ^= 1, false),
            ("mtime", |s| s.mtime.nanoseconds ^= 1, false),
            ("mtime seconds", |s| s.mtime.seconds ^= 1, false),
            (
                "btime",
                |s| s.btime = Some(s.mtime).map(|mut t| (t.seconds ^= 1, t).1),
                false,
            ),
            ("no btime", |s| s.btime = None, true),
            ("ctime", |s| s.ctime.seconds ^= 1, true),
            ("nlink", |s| s.nlink += 1, true),
            ("identity", |s| s.identity.inode ^= 1, true),
        ];
        for (what, change, same) in changes {
            let mut later = before;
            change(&mut later);
            let later = Likeness::walked(Seen::from_status(&later), hash, &object);
            assert_eq!(first.same_file(&later), same, "{}", what);
            assert_eq!(later.same_file(&first), same, "{}", what);
        }
        let other_data = Likeness::walked(Seen::from_status(&before), Some(Sha256::digest(b"other")), &object);
        let no_data = Likeness::walked(Seen::from_status(&before), None, &object);
        let mut recorded = object.clone();
        recorded.inode_mut().set_uid(Some(3));
        let other_fields = Likeness::walked(Seen::from_status(&before), hash, &recorded);
        let given = Likeness::given(&object);
        assert!(first.same_file(&no_data) && no_data.same_file(&first));
        for other in [other_data, other_fields, given] {
            assert!(!first.same_file(&other) && !other.same_file(&first), "{:?}", other);
        }
        assert!(given.same_file(&Likeness::given(&object)));
        assert!(!given.same_file(&Likeness::given(&recorded)));
    }

    /// The fields that have to be the same on all file objects of one
    /// `inodeToken` are those the specification names, as a record has
    /// them. Nothing else of an object counts.
    #[test]
    fn fields_that_have_to_agree() {
        let mut base = FileObject::new(name("first"));
        base.inode_mut().set_mode(Some(Mode::from_bits_truncate(0o644)));
        base.set_size(Some(5));
        let fields = Likeness::fields(&base);
        type Change = fn(&mut FileObject);
        let counted: [(&str, Change); 20] = [
            ("type", |o| o.set_inode_type(InodeType::Fifo)),
            ("mode", |o| {
                o.inode_mut().set_mode(Some(Mode::from_bits_truncate(0o600)))
            }),
            ("no mode", |o| o.inode_mut().set_mode(None)),
            ("uid", |o| o.inode_mut().set_uid(Some(0))),
            ("gid", |o| o.inode_mut().set_gid(Some(0))),
            ("userName", |o| o.inode_mut().set_user_name(Some("root".into()))),
            ("groupName", |o| o.inode_mut().set_group_name(Some("root".into()))),
            ("mTimeNSec", |o| o.inode_mut().set_mtime_nsec(Some(0))),
            ("size", |o| o.set_size(Some(6))),
            ("no size", |o| o.set_size(None)),
            ("sha256", |o| o.set_sha256(Some(Sha256::digest(b"hello")))),
            ("major", |o| o.set_major(Some(0))),
            ("minor", |o| o.set_minor(Some(0))),
            ("an attribute", |o| drop(o.inode_mut().add_user_xattr("a", "b"))),
            ("flagAppendOnly", |o| o.inode_mut().set_flag_append_only(Some(true))),
            ("flagImmutable", |o| o.inode_mut().set_flag_immutable(Some(true))),
            ("flagNoAtime", |o| o.inode_mut().set_flag_no_atime(Some(true))),
            ("flagNoCow", |o| o.inode_mut().set_flag_no_cow(Some(true))),
            ("flagNoDump", |o| o.inode_mut().set_flag_no_dump(Some(true))),
            ("uid for gid", |o| {
                o.inode_mut().set_uid(Some(4));
                o.inode_mut().set_gid(None);
            }),
        ];
        let mut seen = vec![fields];
        for (what, change) in counted {
            let mut changed = base.clone();
            change(&mut changed);
            let fields = Likeness::fields(&changed);
            assert!(!seen.contains(&fields), "{}", what);
            seen.push(fields);
        }
        // Where an attribute ends and its value starts counts, and so does
        // which attribute has which value.
        let attributes = |pairs: &[(&str, &str)]| {
            let mut object = base.clone();
            for (name, value) in pairs {
                object.inode_mut().add_user_xattr(*name, *value);
            }
            Likeness::fields(&object)
        };
        let different = [
            attributes(&[("ab", "c")]),
            attributes(&[("a", "bc")]),
            attributes(&[("a", "b"), ("c", "")]),
            attributes(&[("a", ""), ("c", "b")]),
            attributes(&[("a", ""), ("b", "c")]),
        ];
        for (index, one) in different.iter().enumerate() {
            assert!(!different[..index].contains(one) && !seen.contains(one), "{}", index);
        }
        let ignored: [(&str, Change); 10] = [
            ("name", |o| o.set_name(name("second"))),
            ("inodeToken", |o| o.set_inode_token(NonZeroU64::new(7))),
            ("validity", |o| o.validity_window_mut().valid_since_usec = 1),
            ("readOnly", |o| o.inode_mut().set_read_only(Some(false))),
            ("flagHidden", |o| o.set_flag_hidden(Some(true))),
            ("a cleared flag", |o| o.inode_mut().set_flag_immutable(Some(false))),
            ("no attributes", |o| {
                o.inode_mut().set_user_xattrs(Some(Default::default()))
            }),
            ("a filled-in hash", |o| {
                o.set_sha256(Some(Sha256::EMPTY));
                let mut marks = o.own_filled_in();
                marks.insert(Field::Sha256);
                o.set_own_filled_in(marks);
            }),
            ("contents", |o| o.put_contents(vec![crate::ContentsObject::default()])),
            ("gptLabel", |o| o.gpt_or_insert_default().label = Some("esp".into())),
        ];
        for (what, change) in ignored {
            let mut changed = base.clone();
            change(&mut changed);
            assert_eq!(Likeness::fields(&changed), fields, "{}", what);
        }
        // A size a reader filled in is not in the record.
        let mut filled = base.clone();
        let mut marks = filled.own_filled_in();
        marks.insert(Field::Size);
        filled.set_own_filled_in(marks);
        let mut without = base.clone();
        without.set_size(None);
        assert_eq!(Likeness::fields(&filled), Likeness::fields(&without));
    }

    /// The first name of a group makes the group. Another name of the same
    /// file is one of the group, and one of another file gets the first
    /// name back. That holds for groups in memory and for groups on disk,
    /// while the table grows many times over, with only a few of its pages
    /// in memory. Groups of files of a tree and groups of file
    /// objects of a caller are apart.
    #[test]
    fn groups() {
        let (tmp, mut scratch) = scratch("hardlink-groups");
        let mut table = small();
        assert_eq!(table.store.pages(), 0);
        let count = 6000;
        let key = |index: u64| match index % 3 {
            0 => GroupKey::Given(NonZeroU64::new(index + 1).unwrap()),
            _ => walked(index + 1),
        };
        let first = |index: u64| {
            name(&format!(
                "dir/{}/first-{}",
                "x".repeat((index % 200) as usize + 1),
                index
            ))
        };
        let mut model = HashMap::new();
        for index in 0..count {
            let likeness = likeness(index, &index.to_le_bytes());
            let noted = table.note(&mut scratch, &key(index), &first(index), &likeness).unwrap();
            assert_eq!(noted, Noted::First, "{}", index);
            model.insert(key(index), (first(index), likeness));
            // Every group so far is found as it went in, now and then.
            if index % 500 == 0 || index + 1 == count {
                for (key, (first, likeness)) in &model {
                    let again = table.note(&mut scratch, key, &name("another"), likeness).unwrap();
                    assert_eq!(again, Noted::Again);
                    let other = self::likeness(u64::MAX, b"other");
                    let differs = table.note(&mut scratch, key, &name("another"), &other).unwrap();
                    assert_eq!(differs, Noted::Differs(first.clone()));
                }
            }
        }
        assert_eq!(table.groups, count);
        assert!(matches!(table.store, Store::Disk(_)), "{:?}", table.store);
        // Three quarters of the room of the level are taken at most, and
        // the groups that came while the round that goes on did.
        let in_round = table.round.map_or(0, |began| count - began);
        assert!(table.level.is_power_of_two() && (count - in_round) * 4 <= table.level * SLOTS as u64 * 3);
        assert!(table.split <= PACE * in_round);
        assert!(matches!(table.names, Names::Disk { .. }));
        check_table(&mut table, &mut scratch);
        // The same token for a number and for an inode number are two
        // groups.
        assert!(model.contains_key(&walked(2)) && model.contains_key(&GroupKey::Given(NonZeroU64::new(1).unwrap())));
        // Nothing has a name in the directory of the scratch file.
        assert_eq!(fs::read_dir(&tmp.0).unwrap().count(), 0);
    }

    /// A table stays in memory until its pages and the first names of its
    /// groups, with the pages a round takes for a while, would take more
    /// than their limit. Then it moves to the scratch file as it is, and
    /// only then is the scratch file made. The round goes on there.
    #[test]
    fn moves_to_disk_once() {
        let (_tmp, mut scratch) = scratch("hardlink-move");
        let mut table = HardlinkTable::new();
        let likeness = likeness(1, b"1");
        // A table of half the limit cannot grow in memory any more, and a
        // round begins at three quarters of its slots.
        let in_memory = (MEMORY_LIMIT / 2 / PAGE_SIZE * SLOTS * 3 / 4) as u64;
        for index in 0..in_memory {
            let noted = table.note(&mut scratch, &walked(index), &name("n"), &likeness).unwrap();
            assert_eq!(noted, Noted::First);
            assert!(matches!(table.store, Store::Memory(_)), "{}", index);
        }
        assert_eq!(table.level as usize * PAGE_SIZE, MEMORY_LIMIT / 2);
        assert!(table.round.is_none() && table.is_full());
        table
            .note(&mut scratch, &walked(in_memory), &name("n"), &likeness)
            .unwrap();
        let Store::Disk(disk) = &table.store else {
            panic!("{:?}", table.growth);
        };
        assert_eq!(disk.cache.len(), CACHED_PAGES * PAGE_SIZE);
        // The group that began the round split two pages, on disk.
        assert_eq!(
            (table.level as usize * PAGE_SIZE, table.split),
            (MEMORY_LIMIT / 2, PACE)
        );
        // Long names move a table earlier.
        let mut table = HardlinkTable::new();
        let long = name(&"n".repeat(Name::MAX_LEN));
        let mut noted = 0;
        while matches!(table.store, Store::Memory(_)) {
            table.note(&mut scratch, &walked(noted), &long, &likeness).unwrap();
            noted += 1;
        }
        assert!(noted < in_memory / 4, "{}", noted);
        assert!((noted as usize) * Name::MAX_LEN <= MEMORY_LIMIT);
        let other = self::likeness(2, b"2");
        let differs = table.note(&mut scratch, &walked(0), &name("m"), &other).unwrap();
        assert_eq!(differs, Noted::Differs(long));
    }

    /// The first names come back from memory and from disk, short and as
    /// long as a name gets, also those that were not written out yet.
    #[test]
    fn first_names() {
        let (_tmp, mut scratch) = scratch("hardlink-names");
        let mut table = small();
        let likeness = likeness(1, b"1");
        let other = self::likeness(2, b"2");
        let first = |index: u64| match index % 7 {
            0 => name(&format!("{}{}", "long/".repeat(818), "names")),
            1 => name("a"),
            2 => NameBuf::default(),
            _ => name(&format!("{}/\u{fc}-{}", "d".repeat((index % 97) as usize + 1), index)),
        };
        let count = 3000;
        for index in 0..count {
            table
                .note(&mut scratch, &walked(index), &first(index), &likeness)
                .unwrap();
            for earlier in [0, index / 2, index] {
                let differs = table.note(&mut scratch, &walked(earlier), &name("x"), &other).unwrap();
                assert_eq!(differs, Noted::Differs(first(earlier)), "{} {}", index, earlier);
            }
        }
        let Names::Disk { written, pending, .. } = &table.names else {
            panic!("{:?}", table.names);
        };
        assert!(*written > NAMES_BUFFER_SIZE as u64 && pending.len() <= NAMES_BUFFER_SIZE);
    }

    /// The groups get their tokens in the order they are asked for them,
    /// from 1 on, and keep them, while the table grows as well. A group that
    /// is not in the table has none.
    #[test]
    fn tokens() {
        let (_tmp, mut scratch) = scratch("hardlink-tokens");
        let mut table = small();
        let likeness = likeness(1, b"1");
        let count = 2000;
        for index in 0..count {
            table.note(&mut scratch, &walked(index), &name("n"), &likeness).unwrap();
        }
        // Not in the order the groups were made in.
        let order: Vec<u64> = (0..count).map(|index| index * 7919 % count).collect();
        for (asked, index) in order.iter().enumerate() {
            let token = table.token(&mut scratch, &walked(*index)).unwrap();
            assert_eq!(token.get(), asked as u64 + 1);
            assert_eq!(table.token(&mut scratch, &walked(*index)).unwrap(), token);
        }
        for index in count..2 * count {
            table.note(&mut scratch, &walked(index), &name("n"), &likeness).unwrap();
        }
        for (asked, index) in order.iter().enumerate() {
            let token = table.token(&mut scratch, &walked(*index)).unwrap();
            assert_eq!(token.get(), asked as u64 + 1);
        }
        assert_eq!(table.token(&mut scratch, &walked(count)).unwrap().get(), count + 1);
        let unknown = table.token(&mut scratch, &walked(u64::MAX)).unwrap_err();
        assert_eq!(unknown.kind(), io::ErrorKind::InvalidData);
        let unknown = HardlinkTable::new().token(&mut scratch, &walked(1)).unwrap_err();
        assert_eq!(unknown.kind(), io::ErrorKind::InvalidData);
    }

    /// Room is made a part at a time, with as much reading and writing as
    /// the budget of each step allows, and the groups are all there once
    /// it is made. No group waits for more than two splits, and with a
    /// budget of a page at most each split takes a step of its own. The
    /// group that moves the table to disk waits for the move, which writes
    /// a page a step with the smallest budget. Without a budget nothing is
    /// done, and where there is room nothing is to do.
    #[test]
    fn makes_room_in_steps() {
        for (budget, memory) in [
            (1, 8 * PAGE_SIZE),
            (PAGE_SIZE as u64, 8 * PAGE_SIZE),
            (3 * PAGE_SIZE as u64 + 1, usize::MAX),
        ] {
            let (_tmp, mut scratch) = scratch("hardlink-steps");
            let mut table = HardlinkTable::with_limits(TableLimits {
                memory,
                first_pages: 1,
                cached_pages: 3,
            });
            let likeness = likeness(1, b"1");
            let (mut steps, mut moved) = (0, 0);
            for index in 0..3000 {
                let (splits, pages) = (splits_made(&table), table.store.pages());
                let in_memory = matches!(table.store, Store::Memory(_));
                let mut now = 0;
                while !table.make_room(&mut scratch, budget).unwrap() {
                    assert!(!table.make_room(&mut scratch, 0).unwrap());
                    now += 1;
                }
                assert!(table.make_room(&mut scratch, 0).unwrap());
                let splits = splits_made(&table) - splits;
                assert!(splits <= PACE, "{} splits", splits);
                if in_memory && matches!(table.store, Store::Disk(_)) {
                    // A page of the move a step, and then the splits.
                    assert!(
                        budget > PAGE_SIZE as u64 || now >= pages,
                        "{} steps for {} pages",
                        now,
                        pages
                    );
                    moved += 1;
                } else if budget <= PAGE_SIZE as u64 {
                    assert_eq!(now, splits.saturating_sub(1), "{} {}", budget, index);
                } else {
                    assert_eq!(now, 0, "{} {}", budget, index);
                }
                steps += now;
                let noted = table.note(&mut scratch, &walked(index), &name("n"), &likeness).unwrap();
                assert_eq!(noted, Noted::First);
            }
            assert_eq!(moved, u64::from(memory != usize::MAX));
            assert_eq!(matches!(table.store, Store::Memory(_)), memory == usize::MAX);
            assert!(steps > 0 || budget > PAGE_SIZE as u64, "{}", steps);
            for index in 0..3000 {
                let again = table.note(&mut scratch, &walked(index), &name("m"), &likeness).unwrap();
                assert_eq!(again, Noted::Again, "{}", index);
            }
        }
        // A name is noted whatever is left to do before.
        let (_tmp, mut scratch) = scratch("hardlink-steps");
        let mut table = small();
        let likeness = likeness(1, b"1");
        for index in 0..3000 {
            let _ = table.make_room(&mut scratch, 1).unwrap();
            table.note(&mut scratch, &walked(index), &name("n"), &likeness).unwrap();
        }
        assert_eq!(table.groups, 3000);
        check_table(&mut table, &mut scratch);
    }

    /// Once no more names come, nothing is left to finish but a move to
    /// disk that began, which settles a page at a time as well. A round
    /// that goes on stays as it is: the table finds every group and hands
    /// out its token between any two splits. A table without groups never
    /// took room.
    #[test]
    fn settles_in_steps() {
        let (_tmp, mut scratch) = scratch("hardlink-settles");
        let mut table = small();
        let likeness = likeness(1, b"1");
        let mut count = 0;
        // Up to the group whose room begins to move the table to disk,
        // which writes a page with the smallest budget.
        loop {
            if !table.make_room(&mut scratch, 1).unwrap() {
                if matches!(table.growth, Growth::Moving { .. }) {
                    break;
                }
                while !table.make_room(&mut scratch, u64::MAX).unwrap() {}
            }
            table.note(&mut scratch, &walked(count), &name("n"), &likeness).unwrap();
            count += 1;
        }
        let pages = table.store.pages();
        let mut steps = 0;
        while !table.settle(&mut scratch, 1).unwrap() {
            assert!(!table.settle(&mut scratch, 0).unwrap());
            steps += 1;
        }
        // A page a step, and the names with the last one.
        assert_eq!(steps, pages - 1);
        assert!(matches!(table.store, Store::Disk(_)) && matches!(table.growth, Growth::None));
        // The round that begins with the next split stays as it is, with
        // one split.
        assert!(
            table.round.is_none() && table.is_full() && table.split == 0,
            "{:?}",
            table
        );
        assert!(!table.make_room(&mut scratch, 1).unwrap());
        assert!(table.round.is_some() && table.split == 1, "{:?}", table);
        assert!(table.settle(&mut scratch, 0).unwrap() && table.settle(&mut scratch, u64::MAX).unwrap());
        assert_eq!(table.split, 1);
        check_table(&mut table, &mut scratch);
        // Every group is there, and gets its token.
        for index in 0..count {
            assert_eq!(table.token(&mut scratch, &walked(index)).unwrap().get(), index + 1);
        }
        assert_eq!(table.split, 1);
        // A group that comes goes on with the round.
        table.note(&mut scratch, &walked(count), &name("n"), &likeness).unwrap();
        assert_eq!(table.split, PACE);
        assert_eq!(table.token(&mut scratch, &walked(count)).unwrap().get(), count + 1);
        check_table(&mut table, &mut scratch);
        let in_use = scratch.blocks_in_use();
        let mut none = HardlinkTable::new();
        assert!(none.make_room(&mut scratch, u64::MAX).unwrap() && none.settle(&mut scratch, u64::MAX).unwrap());
        assert_eq!(none.store.pages(), 0);
        assert_eq!(scratch.blocks_in_use(), in_use);
    }

    /// The tokens of a table in memory cost nothing. Those of a table on
    /// disk cost a page for every page that is read from its scratch file
    /// or written to it for them, and nothing where memory holds the page
    /// of the group. So with room in memory for every page a page is read
    /// once at most and none is written, and with room for one page nearly
    /// every token reads its page, and writes out the page of the token
    /// before it where that token was new. A page costs as many bytes as
    /// it has, no more and no less: with room for one page, a token costs
    /// the page that is read for it, and the page that is written out to
    /// make room for that one if it changed.
    #[test]
    fn what_tokens_cost() {
        /// How many groups each table has.
        const GROUPS: u64 = 2_000;
        /// Room for every page of a table of that many groups: a prime.
        const EVERY_PAGE: usize = 1021;
        let likeness = likeness(1, b"1");
        let (_tmp, mut scratch) = scratch("hardlink-cost");
        let mut in_memory = HardlinkTable::new();
        for index in 0..GROUPS {
            in_memory
                .note(&mut scratch, &walked(index), &name("n"), &likeness)
                .unwrap();
        }
        for index in 0..GROUPS {
            assert_eq!(in_memory.token(&mut scratch, &walked(index)).unwrap().get(), index + 1);
        }
        assert!(matches!(in_memory.store, Store::Memory(_)));
        assert_eq!(in_memory.token_cost(), 0);
        for cached_pages in [1, EVERY_PAGE] {
            let mut table = HardlinkTable::with_limits(TableLimits {
                memory: 8 * PAGE_SIZE,
                first_pages: 1,
                cached_pages,
            });
            for index in 0..GROUPS {
                table.note(&mut scratch, &walked(index), &name("n"), &likeness).unwrap();
            }
            assert!(matches!(table.store, Store::Disk(_)));
            let pages = table.store.pages();
            assert!(pages < EVERY_PAGE as u64);
            // What the names cost is none of this.
            assert_eq!(table.token_cost(), 0);
            let mut costs = [0; 2];
            for cost in &mut costs {
                let before = table.token_cost();
                for index in 0..GROUPS {
                    assert_eq!(table.token(&mut scratch, &walked(index)).unwrap().get(), index + 1);
                }
                *cost = table.token_cost() - before;
            }
            let [new, again] = costs.map(|cost| cost / PAGE_COST);
            if cached_pages == EVERY_PAGE {
                assert!(new <= pages && again == 0, "{} {}", new, again);
            } else {
                // A read for nearly every token, and a write as well where
                // the tokens are new.
                assert!((GROUPS / 2..=2 * GROUPS).contains(&again), "{}", again);
                assert!((again + GROUPS / 2..=4 * GROUPS).contains(&new), "{} {}", new, again);
            }
        }
        /// The bytes of a page.
        const PAGE: u64 = PAGE_SIZE as u64;
        let mut table = HardlinkTable::with_limits(TableLimits {
            memory: 8 * PAGE_SIZE,
            first_pages: 1,
            cached_pages: 1,
        });
        for index in 0..GROUPS {
            table.note(&mut scratch, &walked(index), &name("n"), &likeness).unwrap();
        }
        // What the names left changed in the cache, or waiting beside it,
        // is written out first, so that every token reads its page.
        let Store::Disk(disk) = &mut table.store else {
            unreachable!()
        };
        disk.flush(&mut scratch).unwrap();
        // Two groups of two pages, each in the page its key belongs into,
        // so that one page is read to find it.
        let mut at_home = Vec::new();
        for index in 0..GROUPS {
            let key = walked(index).pack();
            let home = table.home(&key);
            let found = table.find(&mut scratch, &key).unwrap().unwrap().0;
            if found == home && at_home.iter().all(|&(_, other)| other != home) {
                at_home.push((index, home));
            }
            if at_home.len() == 2 {
                break;
            }
        }
        let [(one, _), (other, _)] = at_home[..] else {
            panic!("no two groups in pages of their own: {:?}", at_home);
        };
        let mut cost = |index: u64| {
            let before = table.token_cost();
            table.token(&mut scratch, &walked(index)).unwrap();
            table.token_cost() - before
        };
        // The first token is new, so its page changes and is written out
        // for the page of the second one, which is new as well.
        cost(one);
        assert_eq!(cost(other), 2 * PAGE);
        assert_eq!(cost(one), 2 * PAGE);
        // Neither page changes any more.
        assert_eq!(cost(other), PAGE);
        assert_eq!(cost(other), 0);
        assert_eq!(cost(one), PAGE);
    }

    /// A table on disk keeps its pages and its names in blocks of the one
    /// scratch file of its scratch space, round after round. The pages keep
    /// the blocks they have and take more as splits add pages, a page a
    /// block here, and nothing is copied. No other file is made, and the
    /// file is one of the files of the manifest's own. A table that is given
    /// up gives every block back, after which the file is empty and open,
    /// and the next table begins it again. A table that is dropped keeps its
    /// blocks from going back, and the file is closed with the scratch
    /// space.
    #[test]
    fn keeps_its_pages_in_blocks() {
        /// How many rounds the table goes through on disk here.
        const ROUNDS: usize = 6;
        let (tmp, mut scratch) = scratch_in_blocks("hardlink-kept", PAGE_SIZE as u64);
        let likeness = likeness(1, b"1");
        let mut file: Option<InodeId> = None;
        for given_up in [true, false] {
            let mut table = small();
            let (mut count, mut rounds) = (0, 0);
            // The blocks of the pages after the name before.
            let mut had: Vec<u64> = Vec::new();
            while rounds < ROUNDS {
                let level = table.level;
                table.note(&mut scratch, &walked(count), &name("n"), &likeness).unwrap();
                count += 1;
                let files = OpenFile::made_in(&tmp.0);
                let Store::Disk(disk) = &table.store else {
                    assert!(files.iter().all(|file| file.size == 0), "{:?}", files);
                    continue;
                };
                assert_eq!(files.len(), 1, "{:?}", files);
                assert_eq!(*file.get_or_insert(files[0].inode), files[0].inode);
                assert!(scratch.own_files().contains(&files[0].status).unwrap());
                let blocks: Vec<u64> = disk.file.bytes.blocks.iter().map(Block::number).collect();
                assert!(blocks.starts_with(&had), "{:?} {:?}", had, blocks);
                assert_eq!(blocks.len() as u64, disk.file.held());
                had = blocks;
                assert_eq!(scratch.blocks_in_use(), blocks_of(&table));
                if table.level != level {
                    rounds += 1;
                }
            }
            if given_up {
                table.give_back(&mut scratch);
                assert_eq!(scratch.blocks_in_use(), 0);
                let files = OpenFile::made_in(&tmp.0);
                assert!(files.len() == 1 && files[0].size == 0, "{:?}", files);
            } else {
                let in_use = scratch.blocks_in_use();
                drop(table);
                assert_eq!(scratch.blocks_in_use(), in_use);
                let files = OpenFile::made_in(&tmp.0);
                assert!(files.len() == 1 && files[0].size > 0, "{:?}", files);
            }
        }
        drop(scratch);
        assert!(OpenFile::made_in(&tmp.0).is_empty());
    }

    /// A scratch file that does not hold what was written to it is an
    /// error, whatever it holds instead.
    #[test]
    fn changed_scratch_files() {
        type Damage = fn(&mut HardlinkTable, &Scratch);
        /// Writes `bytes` over the bytes from `at` on of the pages of
        /// `table`, which are in blocks of `scratch`.
        fn over_pages(table: &HardlinkTable, scratch: &Scratch, at: u64, bytes: &[u8]) {
            let Store::Disk(disk) = &table.store else {
                unreachable!()
            };
            let file = scratch.blocks_file().unwrap();
            file.write_all_at(bytes, in_file(scratch, &disk.file.bytes, at))
                .unwrap();
        }
        let damages: [(&str, Damage); 5] = [
            ("marks", |table, scratch| {
                // Every page is marked as one that overflowed, full or
                // not.
                for page in 0..table.store.pages() {
                    let at = PageFile::offset(page) + size_of::<u16>() as u64;
                    over_pages(table, scratch, at, &OVERFLOWED.to_le_bytes());
                }
            }),
            ("counts", |table, scratch| {
                for page in 0..table.store.pages() {
                    over_pages(table, scratch, PageFile::offset(page), &[0xff; HEADER_SIZE]);
                }
            }),
            ("slots", |table, scratch| {
                for page in 0..table.store.pages() {
                    let at = PageFile::offset(page) + (HEADER_SIZE + KEY_SIZE) as u64;
                    over_pages(table, scratch, at, &[0xff; SLOT_SIZE - KEY_SIZE]);
                }
            }),
            ("a shorter file", |_, scratch| {
                scratch.blocks_file().unwrap().set_len(0).unwrap();
            }),
            ("names", |table, scratch| {
                let Names::Disk { bytes, .. } = &table.names else {
                    unreachable!()
                };
                let (file, size) = (scratch.blocks_file().unwrap(), scratch.block_size());
                for block in &bytes.blocks {
                    let garbage = vec![0xff; usize::try_from(size).unwrap()];
                    file.write_all_at(&garbage, block.number() * size).unwrap();
                }
            }),
        ];
        for (what, damage) in damages {
            let (_tmp, mut scratch) = scratch_in_blocks("hardlink-damage", PAGE_SIZE as u64);
            let mut table = small();
            let likeness = likeness(1, b"1");
            let other = self::likeness(2, b"2");
            let count = 3000;
            for index in 0..count {
                let first = name(&format!("{}/{}", "d".repeat(100), index));
                table.note(&mut scratch, &walked(index), &first, &likeness).unwrap();
            }
            let Store::Disk(disk) = &mut table.store else {
                unreachable!()
            };
            disk.flush(&mut scratch).unwrap();
            disk.numbers.fill(DiskPages::NONE);
            damage(&mut table, &scratch);
            let failed = (0..count)
                .filter(|&index| {
                    let noted = table.note(&mut scratch, &walked(index), &name("m"), &other);
                    let token = table.token(&mut scratch, &walked(index));
                    noted.is_err() || token.is_err()
                })
                .count();
            assert!(failed > 0, "{}", what);
            // Whatever is there, a group that seems new still goes in or
            // fails. It fails where the marks say that every page was
            // full, and is not looked for in all of the table first.
            let new = table.note(&mut scratch, &walked(count), &name("new"), &likeness);
            assert!(what != "marks" || new.is_err(), "{:?}", new);
        }
    }

    /// A group on disk whose token was not handed out yet, not even as the
    /// next one, is damage: no group has a token that was not handed out.
    #[test]
    fn tokens_that_were_not_handed_out() {
        let (_tmp, mut scratch) = scratch_in_blocks("hardlink-unknown-token", PAGE_SIZE as u64);
        let mut table = small();
        let likeness = likeness(1, b"1");
        for index in 0..300 {
            table.note(&mut scratch, &walked(index), &name("n"), &likeness).unwrap();
        }
        for index in 0..10 {
            assert_eq!(table.token(&mut scratch, &walked(index)).unwrap().get(), index + 1);
        }
        let (number, slot) = table.find(&mut scratch, &walked(10).pack()).unwrap().unwrap();
        let Store::Disk(disk) = &mut table.store else {
            unreachable!()
        };
        disk.flush(&mut scratch).unwrap();
        disk.numbers.fill(DiskPages::NONE);
        // The token that is handed out next.
        let at = PageFile::offset(number) + (HEADER_SIZE + slot * SLOT_SIZE + TOKEN_AT) as u64;
        let next = (table.tokens + 1).to_le_bytes();
        scratch
            .blocks_file()
            .unwrap()
            .write_all_at(&next, in_file(&scratch, &disk.file.bytes, at))
            .unwrap();
        let e = table.token(&mut scratch, &walked(10)).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
    }

    /// The last page of a table on disk passes no group on, since no page
    /// is behind it. A mark on it is damage, which a lookup that the mark
    /// sends past it finds.
    #[test]
    fn a_mark_on_the_last_page() {
        let (_tmp, mut scratch) = scratch_in_blocks("hardlink-last-mark", PAGE_SIZE as u64);
        let mut table = HardlinkTable::with_limits(TableLimits {
            memory: 1,
            first_pages: 2,
            cached_pages: 1,
        });
        // Every key belongs into the last page, which fills up and passes
        // none on yet.
        table.hasher = chosen(0, 0, 100);
        let likeness = likeness(1, b"1");
        for index in 0..SLOTS as u64 {
            table.note(&mut scratch, &walked(index), &name("n"), &likeness).unwrap();
        }
        assert_eq!((table.level, table.store.pages()), (2, 2));
        let Store::Disk(disk) = &mut table.store else {
            unreachable!()
        };
        disk.flush(&mut scratch).unwrap();
        disk.numbers.fill(DiskPages::NONE);
        let at = PageFile::offset(1) + size_of::<u16>() as u64;
        scratch
            .blocks_file()
            .unwrap()
            .write_all_at(&OVERFLOWED.to_le_bytes(), in_file(&scratch, &disk.file.bytes, at))
            .unwrap();
        let missing = walked(SLOTS as u64).pack();
        assert_eq!(
            table.find(&mut scratch, &missing).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    /// While a round goes on, memory holds the pages of the level three
    /// times over for a while, as it makes room for those the round adds.
    /// So a table moves to disk as the group comes that begins a round,
    /// where those pages, its names and room for one more name take more
    /// than its limit, and stays in memory where they take that limit.
    #[test]
    fn moves_to_disk_as_a_round_begins() {
        /// The level of the table, where the round begins.
        const LEVEL: u64 = 4;
        let (_tmp, mut scratch) = scratch("hardlink-round-move");
        let likeness = likeness(1, b"1");
        // The groups that take the level to three quarters of its room.
        let full = LEVEL * SLOTS as u64 * 3 / 4;
        let mut probe = HardlinkTable::with_limits(TableLimits {
            memory: usize::MAX,
            first_pages: LEVEL,
            cached_pages: 1,
        });
        for index in 0..full {
            probe.note(&mut scratch, &walked(index), &name("n"), &likeness).unwrap();
        }
        assert!(probe.is_full() && probe.round.is_none());
        let round = 3 * LEVEL as usize * PAGE_SIZE + probe.names.in_memory() + Name::MAX_LEN;
        for (limit, moves) in [(round - 1, true), (round, false)] {
            let mut table = HardlinkTable::with_limits(TableLimits {
                memory: limit,
                first_pages: LEVEL,
                cached_pages: 1,
            });
            for index in 0..full {
                table.note(&mut scratch, &walked(index), &name("n"), &likeness).unwrap();
                assert!(matches!(table.store, Store::Memory(_)), "{} {}", limit, index);
            }
            table.note(&mut scratch, &walked(full), &name("n"), &likeness).unwrap();
            assert_eq!(matches!(table.store, Store::Disk(_)), moves, "{}", limit);
            table.give_back(&mut scratch);
        }
    }

    /// New pages follow the others without a gap, as a group goes from one
    /// page to the next. A change that would leave one is damage, and
    /// changes nothing.
    #[test]
    fn new_pages_follow_the_others() {
        let (_tmp, mut scratch) = scratch("hardlink-gap");
        let mut store = Store::Memory(vec![0; 2 * PAGE_SIZE]);
        let mut changes = Changes::default();
        changes.pages.insert(3, (vec![1; PAGE_SIZE], true));
        let e = store.take(&mut scratch, changes).unwrap_err();
        assert_eq!((e.kind(), store.pages()), (io::ErrorKind::InvalidData, 2));
        let mut changes = Changes::default();
        changes.pages.insert(2, (vec![1; PAGE_SIZE], true));
        store.take(&mut scratch, changes).unwrap();
        assert_eq!(store.pages(), 3);
    }

    /// A page that waits beside the cache and is put in again waits with
    /// what it was put in with last.
    #[test]
    fn a_waiting_page_put_in_again() {
        let (_tmp, scratch) = scratch("hardlink-waiting");
        let mut pages = DiskPages::new(PageFile::default(), 1);
        let page = |byte| vec![byte; PAGE_SIZE];
        pages.put(0, page(1));
        // Page 1 has the place of page 0, which changed.
        pages.put(1, page(2));
        pages.put(1, page(3));
        assert_eq!(pages.waiting.len(), 1);
        let mut read = page(0);
        pages.copy(&scratch, 1, &mut read).unwrap();
        assert!(read == page(3));
    }

    /// The variable that tells the test binary, run again by
    /// [`memory_stays_flat`], how many names to note.
    const NAMES: &str = "UAPI16_TEST_HARDLINK_NAMES";

    /// What the line starts with that says what was measured.
    const MEASURED: &str = "hard links:";

    /// The resident memory of this process that is its own, in bytes, which
    /// the kernel reports in kilobytes: RssAnon, without the pages of the
    /// files it has mapped. Those of the test binary come and go with the
    /// file system it is on, and are none of the table's. A kernel before
    /// Linux 4.5 does not tell the two apart, and all that is resident is
    /// taken there.
    fn resident() -> u64 {
        let status = fs::read_to_string("/proc/self/status").unwrap();
        let field = |name: &str| status.lines().find_map(|line| line.strip_prefix(name));
        let line = field("RssAnon:").or_else(|| field("VmRSS:")).unwrap();
        let kilobytes: u64 = line.trim().trim_end_matches("kB").trim().parse().unwrap();
        kilobytes * 1024
    }

    /// Notes `names` names of half as many inodes, every inode first and
    /// then every inode again, which is as far apart as the names of an
    /// inode get, and checks that the memory of the process stops growing
    /// once the table is on disk.
    fn note_names(names: u64) {
        let (_tmp, mut scratch) = scratch("hardlink-flat");
        let mut table = HardlinkTable::new();
        let likeness = likeness(1, b"1");
        let inodes = names / 2;
        // By then the table is on disk, has grown there and has every buffer
        // it ever takes.
        let settled = 20_000.min(inodes - 1);
        let started = Instant::now();
        let (mut before, mut most) = (0, 0);
        for round in 0..2 {
            for inode in 0..inodes {
                let first = name(&format!("usr/lib/{:03}/{:07}", inode % 1000, inode));
                let noted = table.note(&mut scratch, &walked(inode), &first, &likeness).unwrap();
                assert_eq!(noted == Noted::First, round == 0);
                if round == 0 && inode == settled {
                    before = resident();
                }
                if inode % 4096 == 0 && (round == 1 || inode > settled) {
                    most = most.max(resident());
                }
            }
        }
        most = most.max(resident());
        let Store::Disk(disk) = &table.store else {
            panic!("{} names stayed in memory", names);
        };
        let Names::Disk { written, .. } = &table.names else {
            unreachable!();
        };
        println!(
            "{} {} names, {} inodes, {:.2} s, resident {} KiB once on disk and {} KiB at most after, \
             table {} MiB, first names {} MiB",
            MEASURED,
            names,
            inodes,
            started.elapsed().as_secs_f64(),
            before / 1024,
            most / 1024,
            PageFile::offset(disk.file.held()) >> 20,
            written >> 20,
        );
        // A table in memory would have grown by megabytes for every round
        // since.
        const SLACK: u64 = 2 * 1024 * 1024;
        assert!(most <= before + SLACK, "{} -> {}", before, most);
    }

    /// Runs the test binary again to note `names` names in a process that
    /// does nothing else, so that its memory is that of the table.
    fn stays_flat(names: u64) {
        let output = Command::new(env::current_exe().unwrap())
            .args(["--exact", "hardlink::tests::memory_stays_flat", "--nocapture"])
            .env(NAMES, names.to_string())
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "{}\n{}",
            said,
            String::from_utf8_lossy(&output.stderr)
        );
        // The harness can have its own words in front on the same line.
        if let Some(measured) = said.lines().find_map(|line| line.find(MEASURED).map(|at| &line[at..])) {
            println!("{}", measured);
        }
    }

    /// The memory of the table does not grow with the number of names
    /// once it is on disk.
    #[test]
    fn memory_stays_flat() {
        match env::var(NAMES) {
            Ok(names) => note_names(names.parse().unwrap()),
            Err(_) => stays_flat(100_000),
        }
    }

    /// The same for a million names.
    #[test]
    #[ignore = "notes a million names"]
    fn memory_stays_flat_for_a_million_names() {
        stays_flat(1_000_000);
    }

    /// The same for ten million names, with a scratch file of gigabytes.
    #[test]
    #[ignore = "notes ten million names"]
    fn memory_stays_flat_for_ten_million_names() {
        stays_flat(10_000_000);
    }

    /// Every name of an inode is held against the first name that was
    /// noted of it. A name that does not show the file the first name
    /// showed is a hard-link mismatch that names both, also a name that was
    /// noted before and shows another file now. The first name itself,
    /// noted again, is a file that changed.
    #[test]
    fn errors() {
        let (_tmp, mut scratch) = scratch("hardlink-errors");
        let mut table = HardlinkTable::new();
        let (first, second) = (name("a/first \"name\""), name("b/second"));
        let noted = table
            .note(&mut scratch, &walked(1), &first, &likeness(1, b"1"))
            .unwrap();
        noted.check(&first).unwrap();
        let again = table
            .note(&mut scratch, &walked(1), &second, &likeness(1, b"1"))
            .unwrap();
        again.check(&second).unwrap();
        let differs = table
            .note(&mut scratch, &walked(1), &second, &likeness(1, b"2"))
            .unwrap();
        let e = differs.check(&second).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::HardlinkMismatch);
        assert_eq!(
            (e.name(), e.hardlink_name()),
            (Some("b/second"), Some("a/first \"name\""))
        );
        assert_eq!(
            e.to_string(),
            r#"b/second: is a name of the inode of 'a/first \"name\"', but does not show the same file"#
        );
        let differs = table
            .note(&mut scratch, &walked(1), &first, &likeness(1, b"2"))
            .unwrap();
        let e = differs.check(&first).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Changed);
        assert_eq!((e.name(), e.hardlink_name()), (Some(first.as_str()), None));
    }

    /// A scratch file that cannot be read fails what needs it and leaves
    /// the table as it was.
    #[test]
    fn failures() {
        let (_tmp, mut scratch) = scratch("hardlink-failed");
        let mut table = small();
        let likeness = likeness(1, b"1");
        let mut count = 0;
        // Up to a table on disk that is three quarters full.
        while !(matches!(table.store, Store::Disk(_)) && table.is_full()) {
            table.note(&mut scratch, &walked(count), &name("n"), &likeness).unwrap();
            count += 1;
        }
        // Memory holds no page, and the file is as long as `len` says.
        let shorten = |table: &mut HardlinkTable, scratch: &mut Scratch, len: u64| {
            let Store::Disk(disk) = &mut table.store else {
                unreachable!()
            };
            disk.flush(scratch).unwrap();
            disk.numbers.fill(DiskPages::NONE);
            scratch.blocks_file().unwrap().set_len(len).unwrap();
        };
        let long = scratch.blocks_file().unwrap().metadata().unwrap().len();
        shorten(&mut table, &mut scratch, 0);
        let failed = table.note(&mut scratch, &walked(0), &name("n"), &likeness).unwrap_err();
        assert_eq!(failed.kind(), io::ErrorKind::UnexpectedEof);
        assert!(table.token(&mut scratch, &walked(0)).is_err());
        // With the file as long as it was the table is used again. Its
        // pages read as zeroes now: no group is there.
        shorten(&mut table, &mut scratch, long);
        let noted = table.note(&mut scratch, &walked(0), &name("n"), &likeness).unwrap();
        assert_eq!(noted, Noted::First);
    }

    /// A split that fails, because a page it needs can't be read or a page
    /// it adds can't be written, fails with that error and leaves the table
    /// as it was before it: the splits before it stay, and so does every
    /// group with its first name. Made again, the split goes through, and
    /// no file is made for any of it. Here the file is cut short, and then
    /// every read of the split fails once, one after the other, and on a
    /// table that is the same, every write.
    #[test]
    fn failed_splits() {
        let (likeness, other) = (likeness(1, b"1"), likeness(1, b"2"));
        let first = |index: u64| name(&format!("n{}", index));
        let all_there = |table: &mut HardlinkTable, scratch: &mut Scratch, count: u64| {
            for index in 0..count {
                let again = table.note(scratch, &walked(index), &name("again"), &likeness).unwrap();
                let differs = table.note(scratch, &walked(index), &name("again"), &other).unwrap();
                assert_eq!((again, differs), (Noted::Again, Noted::Differs(first(index))));
            }
        };
        let hasher = KeyHash::new();
        for call in [Call::Read, Call::Write] {
            let (tmp, mut scratch) = scratch_in_blocks("hardlink-split", PAGE_SIZE as u64);
            let mut table = small();
            table.hasher = hasher.clone();
            let mut count = 0;
            // Into a round on disk, a few splits in.
            while !(matches!(table.store, Store::Disk(_)) && table.level >= 16 && table.split >= 4) {
                table
                    .note(&mut scratch, &walked(count), &first(count), &likeness)
                    .unwrap();
                count += 1;
            }
            let made: HashSet<InodeId> = OpenFile::made_in(&tmp.0).iter().map(|file| file.inode).collect();
            let Store::Disk(disk) = &mut table.store else {
                unreachable!()
            };
            disk.flush(&mut scratch).unwrap();
            disk.numbers.fill(DiskPages::NONE);
            let split = table.split;
            let before = state(&table, &scratch);
            if call == Call::Read {
                // The file is cut short, so the pages the split reads are
                // not there.
                let file = scratch.blocks_file().unwrap();
                let mut kept = vec![0; usize::try_from(file.metadata().unwrap().len()).unwrap()];
                file.read_exact_at(&mut kept, 0).unwrap();
                file.set_len(0).unwrap();
                let e = table.make_room(&mut scratch, 1).unwrap_err();
                assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof);
                scratch.blocks_file().unwrap().write_all_at(&kept, 0).unwrap();
                assert_eq!(state(&table, &scratch), before);
            }
            // Every call of the kind fails once, the next one each time,
            // until the split goes through.
            let mut failed = 0;
            for nth in 1.. {
                let faults = Faults::new();
                let errno = [Errno::IO, Errno::NOSPC, Errno::FBIG][(nth % 3) as usize];
                faults.fail(call, nth, errno);
                match table.make_room(&mut scratch, 1) {
                    Err(e) => {
                        assert_eq!(e.raw_os_error(), Some(errno.raw_os_error()), "{:?} {}", call, nth);
                        assert_eq!(state(&table, &scratch), before, "{:?} {}", call, nth);
                        failed += 1;
                    }
                    Ok(_) => {
                        assert!(!faults.failed(), "{:?} {}", call, nth);
                        break;
                    }
                }
            }
            // A page read at least, and the page the split adds written.
            assert!(failed >= 1, "{:?}", call);
            assert_eq!(table.split, split + 1);
            check_table(&mut table, &mut scratch);
            all_there(&mut table, &mut scratch, count);
            table
                .note(&mut scratch, &walked(count), &first(count), &likeness)
                .unwrap();
            count += 1;
            all_there(&mut table, &mut scratch, count);
            for index in 0..count {
                assert_eq!(table.token(&mut scratch, &walked(index)).unwrap().get(), index + 1);
            }
            let files = OpenFile::made_in(&tmp.0);
            assert_eq!(files.iter().map(|file| file.inode).collect::<HashSet<_>>(), made);
        }
    }

    /// The variable that tells the test binary, run again by
    /// [`gives_back_the_files_it_cannot_use`], to do the checks.
    const UNUSABLE_FILES: &str = "UAPI16_TEST_HARDLINK_UNUSABLE_FILES";

    /// How far into a file this process may write at most, as prlimit(1)
    /// prints the hard limit of RLIMIT_FSIZE, if it can be asked.
    fn hard_write_limit() -> Option<String> {
        let pid = std::process::id().to_string();
        let output = Command::new("prlimit")
            .args(["--pid", &pid, "--fsize", "--noheadings", "--raw", "--output", "HARD"])
            .output()
            .ok()?;
        let limit = String::from_utf8_lossy(&output.stdout).trim().to_string();
        (output.status.success() && !limit.is_empty()).then_some(limit)
    }

    /// Sets how far into a file this process may write, with prlimit(1):
    /// with "0" every write to a file fails with EFBIG, where SIGXFSZ is
    /// ignored, and with the hard limit none does that did not before.
    /// Returns whether it is set.
    fn write_limit(soft: &str) -> bool {
        Command::new("prlimit")
            .args(["--pid", &std::process::id().to_string(), &format!("--fsize={}:", soft)])
            .status()
            .is_ok_and(|status| status.success())
    }

    /// A table gives back the blocks it took and can't use, and takes them
    /// again once it can: a move to disk whose scratch file can't be made
    /// takes none, and one that can't be written gives back those it took.
    /// A split that can't write the page it adds fails the name that is
    /// noted as well, and leaves the table as it was before it. So a table
    /// whose move and whose splits failed has its pages and its names in
    /// the one scratch file in the end, and no other file was made. The
    /// test binary runs this test again in a process of its own, which
    /// ignores SIGXFSZ, has few descriptors and sets its own limit with
    /// prlimit(1). It is skipped where that can't be done, and where a write
    /// past the limit does not fail.
    #[test]
    fn gives_back_the_files_it_cannot_use() {
        if env::var_os(UNUSABLE_FILES).is_some() {
            return check_unusable_files();
        }
        let script = concat!(
            r#"trap '' XFSZ; ulimit -n 256 || exit 1; "#,
            r#"exec "$1" --exact hardlink::tests::gives_back_the_files_it_cannot_use --nocapture"#
        );
        let output = Command::new("sh")
            .args(["-c", script, "sh"])
            .arg(env::current_exe().unwrap())
            .env(UNUSABLE_FILES, "1")
            .output()
            .unwrap();
        // A test binary that runs no test succeeds as well.
        let ran = String::from_utf8_lossy(&output.stdout).contains("1 passed");
        assert!(output.status.success() && ran, "{:?}", output);
        eprint!("{}", String::from_utf8_lossy(&output.stderr));
    }

    /// The checks of [`gives_back_the_files_it_cannot_use`].
    fn check_unusable_files() {
        /// How many groups the table gets: it splits pages in four rounds
        /// on disk.
        const GROUPS: u64 = 200;
        /// How many names fail once at least: the one that moves the table
        /// to disk, and one of each round, whose splits add pages.
        const FAILURES: u64 = 5;
        /// The files of a table on disk: the scratch file.
        const FILES: usize = 1;
        let Some(hard) = hard_write_limit().filter(|hard| write_limit(hard)) else {
            eprintln!("skipping: prlimit(1) can't set the limit of this process");
            return;
        };
        // A file system that takes a write past the limit fails nothing.
        let probe = TempDir::new("hardlink-unusable-probe");
        assert!(write_limit("0"));
        let written = fs::write(probe.0.join("probe"), b"x");
        assert!(write_limit(&hard));
        if written.map_err(|e| e.raw_os_error()) != Err(Some(libc::EFBIG)) {
            eprintln!("skipping: a write past the limit on the size of a file does not fail with EFBIG here");
            return;
        }
        let (tmp, mut scratch) = scratch("hardlink-unusable");
        // Every page of the table is in memory, and its names are short
        // and stay there. So it writes to the file only where it moves to
        // disk and where a page is added.
        let mut table = HardlinkTable::with_limits(TableLimits {
            memory: 1,
            first_pages: 1,
            cached_pages: 64,
        });
        let likeness = likeness(1, b"1");
        // No descriptor is left for the scratch file of the move.
        let mut taken = Vec::new();
        loop {
            let flags = rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC;
            match rustix::fs::open("/dev/null", flags, rustix::fs::Mode::empty()) {
                Ok(descriptor) => taken.push(descriptor),
                Err(Errno::MFILE) => break,
                Err(e) => panic!("{}", e),
            }
        }
        let failed = table.note(&mut scratch, &walked(0), &name("n"), &likeness);
        drop(taken);
        assert_eq!(failed.unwrap_err().raw_os_error(), Some(libc::EMFILE));
        assert!(matches!(table.growth, Growth::None) && matches!(table.store, Store::Memory(_)));
        assert!(OpenFile::made_in(&tmp.0).is_empty());
        // No write goes through, and a name that fails for it is noted
        // again with the writes going through.
        let mut failed = 0;
        assert!(write_limit("0"));
        for index in 0..GROUPS {
            let pages = table.store.pages();
            if let Err(e) = table.note(&mut scratch, &walked(index), &name("n"), &likeness) {
                assert_eq!(e.raw_os_error(), Some(libc::EFBIG), "{}", index);
                assert!(matches!(table.growth, Growth::None) && table.store.pages() == pages);
                assert!(write_limit(&hard));
                let noted = table.note(&mut scratch, &walked(index), &name("n"), &likeness);
                assert_eq!(noted.unwrap(), Noted::First);
                assert!(write_limit("0"));
                failed += 1;
            }
        }
        assert!(write_limit(&hard));
        assert!(failed >= FAILURES, "{}", failed);
        let files = OpenFile::made_in(&tmp.0);
        assert_eq!(files.len(), FILES, "{:?}", files);
        check_table(&mut table, &mut scratch);
    }

    /// The variable that tells the test binary, run again inside the
    /// namespaces of [`splits_on_a_full_file_system`], where the tmpfs is
    /// mounted.
    const FULL_DIR: &str = "UAPI16_TEST_HARDLINK_FULL_DIR";

    /// How much room the tmpfs of [`splits_on_a_full_file_system`] has,
    /// in bytes: more than the table takes, and little to fill.
    const FULL_ROOM: u64 = 1024 * 1024;

    /// A file that takes the room its file system has left, and gives it
    /// back. It is open only while it grows, so it is none of the open
    /// files a test finds in its directory. It is removed when it is
    /// dropped.
    #[derive(Debug)]
    struct Filler(PathBuf);

    impl Filler {
        /// Fills the file system: the file grows until a write finds no
        /// room. The tmpfs of the test has room for [`FULL_ROOM`] bytes. A
        /// file that grows past that is on another file system, which the
        /// variable names by mistake. This fails then, and fills no more
        /// of it.
        fn fill(&self) {
            let mut file = fs::OpenOptions::new().create(true).append(true).open(&self.0).unwrap();
            let mut size = file.metadata().unwrap().len();
            let full = loop {
                if let Err(e) = file.write_all(&[0; PAGE_SIZE]) {
                    break e;
                }
                size += PAGE_SIZE as u64;
                assert!(size <= FULL_ROOM, "{:?} is not on the tmpfs of the test", self.0);
            };
            assert_eq!(full.raw_os_error(), Some(libc::ENOSPC));
        }

        /// Gives the room back.
        fn empty(&self) {
            fs::remove_file(&self.0).unwrap();
        }
    }

    impl Drop for Filler {
        /// Removes the file, also where the test fails.
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    /// A split that adds a page needs room for it. On a file system that
    /// is full, the name that is noted fails with ENOSPC then and leaves the
    /// table as it was, and the split goes through once there is room. The
    /// table has its pages and its names in the one scratch file. It holds
    /// every page in memory here, and its names are short and stay there,
    /// so it writes to the file only where it moves to disk and where a
    /// page is added. The test binary runs this test again in a user and
    /// a mount namespace from unshare(1), with its directory on a tmpfs of
    /// a fixed size, which is full for every name once the table is on
    /// disk. It is skipped where unshare can't make the namespaces or no
    /// tmpfs can be mounted in them.
    #[test]
    fn splits_on_a_full_file_system() {
        if let Some(dir) = env::var_os(FULL_DIR) {
            return check_full_file_system(Path::new(&dir));
        }
        let tmp = TempDir::new("hardlink-full");
        let room = format!("size={}", FULL_ROOM);
        let test = "hardlink::tests::splits_on_a_full_file_system";
        tmp.rerun_on("tmpfs", Some(&room), test, FULL_DIR);
    }

    /// The checks of [`splits_on_a_full_file_system`], with the scratch
    /// files in `dir`, where the tmpfs is mounted.
    fn check_full_file_system(dir: &Path) {
        /// How many groups the table gets: it splits pages in four rounds
        /// on disk.
        const GROUPS: u64 = 200;
        /// How many names fail once at least: one of each round, whose
        /// splits add pages.
        const FAILURES: u64 = 4;
        /// The files of a table on disk: the scratch file.
        const FILES: usize = 1;
        let directory = ScratchFile::open_directory(dir).unwrap();
        let mut scratch = Scratch::beside(directory.into());
        let mut table = HardlinkTable::with_limits(TableLimits {
            memory: 1,
            first_pages: 1,
            cached_pages: 64,
        });
        let likeness = likeness(1, b"1");
        // The first name moves the table to disk, which takes room.
        let noted = table.note(&mut scratch, &walked(0), &name("n"), &likeness);
        assert_eq!(noted.unwrap(), Noted::First);
        assert!(matches!(table.store, Store::Disk(_)));
        // From here on the file system is full for every name, and a name
        // that fails for it is noted again once there is room.
        let filler = Filler(dir.join("filler"));
        let mut failed = 0;
        for index in 1..GROUPS {
            filler.fill();
            let pages = table.store.pages();
            if let Err(e) = table.note(&mut scratch, &walked(index), &name("n"), &likeness) {
                assert_eq!(e.raw_os_error(), Some(libc::ENOSPC), "{}", index);
                assert!(matches!(table.growth, Growth::None) && table.store.pages() == pages);
                // The pages, in the first block of the scratch file, and no
                // names, which memory holds.
                let sizes: Vec<u64> = OpenFile::made_in(dir).iter().map(|file| file.size).collect();
                assert_eq!(sizes, [PageFile::offset(pages)], "{}", index);
                filler.empty();
                let noted = table.note(&mut scratch, &walked(index), &name("n"), &likeness);
                assert_eq!(noted.unwrap(), Noted::First);
                assert_eq!(OpenFile::made_in(dir).len(), FILES, "{}", index);
                failed += 1;
            }
        }
        assert!(failed >= FAILURES, "{}", failed);
        // Every group is there.
        for index in 0..GROUPS {
            let again = table.note(&mut scratch, &walked(index), &name("again"), &likeness);
            assert_eq!(again.unwrap(), Noted::Again, "{}", index);
        }
        check_table(&mut table, &mut scratch);
    }

    /// A table that is given up gives every block of the scratch space it
    /// has back, also those of a move to disk that is under way, and those
    /// of a table on disk in the middle of a round. Once every block is
    /// back the scratch file is empty, and stays open.
    #[test]
    fn gives_its_blocks_back() {
        let likeness = likeness(1, b"1");
        for moving in [true, false] {
            let (tmp, mut scratch) = scratch_in_blocks("hardlink-given-back", PAGE_SIZE as u64);
            let mut table = small();
            let under_way = |table: &HardlinkTable| match &table.growth {
                Growth::Moving { .. } => moving,
                Growth::None => !moving && matches!(table.store, Store::Disk(_)) && table.split > 0,
            };
            // Names until the step that makes room for the next one begins
            // the move and does not finish it, or until a round on disk is
            // under way.
            let mut count = 0;
            while !under_way(&table) {
                if table.make_room(&mut scratch, 1).unwrap() {
                    table.note(&mut scratch, &walked(count), &name("n"), &likeness).unwrap();
                    count += 1;
                }
            }
            assert!(scratch.blocks_in_use() > 0 && scratch.blocks_in_use() == blocks_of(&table));
            let open = OpenFile::made_in(&tmp.0);
            assert!(open.len() == 1 && open[0].size > 0, "{:?}", open);
            table.give_back(&mut scratch);
            assert_eq!(scratch.blocks_in_use(), 0);
            let open = OpenFile::made_in(&tmp.0);
            assert!(open.len() == 1 && open[0].size == 0, "{:?}", open);
        }
    }

    /// A table can go to another thread.
    #[test]
    fn send() {
        fn send<T: Send>() {}
        send::<HardlinkTable>();
        send::<Likeness>();
        send::<GroupKey>();
    }
}
