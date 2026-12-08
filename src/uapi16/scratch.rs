// SPDX-License-Identifier: LGPL-2.1-or-later
//! Where a manifest that is being built keeps what it cannot keep in
//! memory: in a file without a name, which is made when it is first
//! needed. A manifest of a small tree never needs one, and nothing is
//! opened for it.
//!
//! A manifest that is created as a file keeps it in the directory it is
//! created in, through the descriptor the file has of that directory, where
//! the file system there makes files without a name, with O_TMPFILE. Any
//! other keeps it in the directory `TMPDIR` names, and in /var/tmp where
//! that names none: /tmp is often memory, and what goes here is what did
//! not fit into memory. So does one that is created on a file system
//! without O_TMPFILE, such as FAT, exFAT or NFS. A file with a name, if
//! only for a moment, can be opened by whoever may open files in its
//! directory, and kept open, and what the merge reads back of it becomes
//! the signed part of the manifest. On a file system that keeps no file to
//! its owner, as FAT doesn't, that is anybody. The directory for temporary
//! files is one the caller trusts instead, and a file there gets a name
//! only where its file system keeps it to its owner, see
//! [`ScratchFile::create_in`]. A `TMPDIR` that is set is used as it is,
//! also where it is in memory, which is its user's choice.
//!
//! Either directory can be in a tree the manifest lists, and a file
//! system can show a file without a name in its directory all the same. So
//! the scratch file is one of the files of the manifest's own, which a walk
//! passes over, and it stays open with them until the manifest is written
//! or given up, see [`OwnFiles`].
//!
//! The file is handed out in blocks of 1 MiB, and the first block makes
//! it, see [`Scratch::take_block`]. Whoever takes a block has it to itself
//! until it gives it back, and writes what it reads of it first. A block
//! that is given back is punched, which gives its room back to the file
//! system where it can do that, and it is handed out again before the file
//! grows. So the file is never longer than the most blocks that were used
//! at one time, also where no hole can be punched. Once every block is
//! back, the file is emptied, which gives back the room of the blocks that
//! were not punched as well, and the next block that is taken begins it
//! again. So a manifest makes one scratch file at most.

use std::env;
use std::ffi::OsString;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::error::{Error, ErrorKind};
use crate::sys::{OwnFiles, ScratchFile};

/// How many bytes a block of the scratch file has. A run of the sort takes
/// whole blocks and leaves the end of its last one empty, which is little
/// next to the 32 MiB of a run, and a merge gives the room of a run back a
/// block at a time.
const BLOCK_SIZE: u64 = 1024 * 1024;

/// How far past its end a file system can have taken room for a file that
/// grows at its end, for what it expects to be written there: xfs takes up
/// to 2^21 blocks, 8 GiB with blocks of 4 KiB and 128 GiB with the largest
/// ones.
const AHEAD: u64 = 128 * 1024 * 1024 * 1024;

/// A block of the scratch file, see [`Scratch::take_block`]. Whoever has it
/// has it to itself, until it gives it back. It can't be copied, so that it
/// is given back once at most.
#[derive(Debug)]
pub(crate) struct Block {
    /// Which block of the file it is, from 0 on.
    number: u64,
}

/// The file that blocks are handed out of, and which of them are given
/// back.
#[derive(Debug)]
struct Blocks {
    file: ScratchFile,
    /// How many blocks were handed out of the file, used or given back:
    /// those from 0 up to this one.
    count: u64,
    /// The blocks that were given back and not handed out since, the one
    /// that was given back last at the end.
    given_back: Vec<u64>,
    /// Whether a block that is given back is punched: until a hole could
    /// not be punched.
    punch: bool,
}

/// The scratch space of a manifest that is being built: the directory its
/// scratch file is made in, the files of the manifest's own, which it is
/// among, and that file, which it hands out in blocks.
#[derive(Debug)]
pub(crate) struct Scratch {
    /// The directory, if it was given or if a file was made already. One
    /// that was given is shared with whoever gave it. Where the file goes
    /// to the directory for temporary files instead, see
    /// [`Scratch::make_file`], that one takes its place.
    directory: Option<Arc<OwnedFd>>,
    /// The files the manifest made itself and has open. The file made here
    /// is one of them, and they keep it open.
    own: OwnFiles,
    /// The file that blocks are handed out of, once one was taken.
    blocks: Option<Blocks>,
    /// How many bytes a block has.
    block_size: u64,
}

impl Scratch {
    /// The variable that names the directory for temporary files.
    const TMPDIR: &'static str = "TMPDIR";
    /// Where temporary files go that can be large, without that variable.
    const VAR_TMP: &'static str = "/var/tmp";

    /// Scratch space in `directory`, the directory a manifest is created
    /// in, which the new file keeps open as well, or in the directory for
    /// temporary files where the file system of `directory` can't make a
    /// file without a name, see [`Scratch::make_file`].
    pub(crate) fn beside(directory: Arc<OwnedFd>) -> Scratch {
        Scratch {
            directory: Some(directory),
            own: OwnFiles::default(),
            blocks: None,
            block_size: BLOCK_SIZE,
        }
    }

    /// Scratch space in the directory for temporary files. The directory
    /// is looked for and opened when the first file is made, so one that
    /// is not there only fails a manifest that needs it.
    pub(crate) fn temporary() -> Scratch {
        Scratch {
            directory: None,
            own: OwnFiles::default(),
            blocks: None,
            block_size: BLOCK_SIZE,
        }
    }

    /// The files the manifest made itself and has open, for whoever walks a
    /// tree for the manifest and passes over them. They are there, and the
    /// scratch file among them open, until this scratch space is dropped.
    pub(crate) fn own_files(&self) -> &OwnFiles {
        &self.own
    }

    /// The same files, for whoever has one more file of the manifest's own
    /// to keep with them.
    pub(crate) fn own_files_mut(&mut self) -> &mut OwnFiles {
        &mut self.own
    }

    /// The directory for temporary files, where `tmpdir` is the value of
    /// `TMPDIR`: the one it names, or /var/tmp if it is not set or empty.
    fn temporary_directory(tmpdir: Option<OsString>) -> PathBuf {
        match tmpdir {
            Some(directory) if !directory.is_empty() => PathBuf::from(directory),
            _ => PathBuf::from(Scratch::VAR_TMP),
        }
    }

    /// Makes the file that is handed out in blocks, which is one of the
    /// files of the manifest's own. In a directory that was given, the one
    /// a manifest is created in, it is made without a name, with O_TMPFILE,
    /// or not at all: where the file system there can't make such a file,
    /// it goes to the directory for temporary files, as where no directory
    /// was given, see the documentation of this module. That one is opened
    /// first, and where it can't be opened or the file can't be made in it,
    /// the error says which directory it is.
    fn make_file(&mut self) -> io::Result<ScratchFile> {
        // Only a directory that was given is there before the file is made.
        if let Some(directory) = &self.directory {
            if let Some(file) = ScratchFile::create_unnamed_in(directory.as_fd(), &mut self.own)? {
                return Ok(file);
            }
        }
        let tmpdir = env::var_os(Scratch::TMPDIR);
        let named = tmpdir.as_ref().is_some_and(|tmpdir| !tmpdir.is_empty());
        let path = Scratch::temporary_directory(tmpdir);
        let first = ScratchFile::open_directory(&path).and_then(|directory| {
            let file = ScratchFile::create_in(directory.as_fd(), &mut self.own)?;
            Ok((directory, file))
        });
        let (directory, file) =
            first.map_err(|e| Error::io_about(ErrorKind::Io, Scratch::unusable(named, &path), e))?;
        self.directory = Some(Arc::new(directory));
        Ok(file)
    }

    /// What an error says of `path`, the directory for temporary files,
    /// which can't be used, where `named` says whether `TMPDIR` names it.
    fn unusable(named: bool, path: &Path) -> String {
        if named {
            format!(
                "the directory {} names, '{}', cannot be used",
                Scratch::TMPDIR,
                path.display()
            )
        } else {
            format!(
                "{} names no directory, and '{}' cannot be used",
                Scratch::TMPDIR,
                path.display()
            )
        }
    }
}

/// The file that is handed out in blocks, see the documentation of this
/// module.
impl Scratch {
    /// How many bytes a block has, see [`Scratch::take_block`].
    pub(crate) fn block_size(&self) -> u64 {
        self.block_size
    }

    /// Hands out a block of the file that is handed out in blocks, see the
    /// documentation of this module: one that was given back, the one that
    /// was given back last, if there is one, and the one behind the others
    /// otherwise. The first block makes the file, and fails where it can't
    /// be made. Nothing else fails here: a block past the end of the file is
    /// there once it is written.
    pub(crate) fn take_block(&mut self) -> io::Result<Block> {
        let blocks = match self.blocks.take() {
            Some(blocks) => blocks,
            None => Blocks {
                file: self.make_file()?,
                count: 0,
                given_back: Vec::new(),
                punch: true,
            },
        };
        let blocks = self.blocks.insert(blocks);
        let number = match blocks.given_back.pop() {
            Some(number) => number,
            None => {
                blocks.count += 1;
                blocks.count - 1
            }
        };
        Ok(Block { number })
    }

    /// Takes back the block `block`, which whoever took it is done with.
    /// Its room goes back to the file system where that can punch a hole
    /// into the file, and it is handed out again before the file grows.
    ///
    /// A hole that cannot be punched is no error, and it is the last one
    /// that is tried: the file system cannot punch holes, or cannot punch
    /// this one, and the room of the block stays taken until it is written
    /// again. Once every block is back, the file is emptied, which gives
    /// that room back as well, and the next block begins the file again. A
    /// file that cannot be emptied keeps its blocks for the next ones.
    pub(crate) fn give_block(&mut self, block: Block) {
        let Some(blocks) = &mut self.blocks else {
            return;
        };
        // Only take_block() makes a block, of this file, and the file is
        // emptied only once every block is back.
        debug_assert!(block.number < blocks.count, "{} {}", block.number, blocks.count);
        if blocks.punch {
            let punched = block
                .number
                .checked_mul(self.block_size)
                .is_some_and(|at| blocks.file.punch_hole(at, self.block_size).is_ok());
            blocks.punch = punched;
        }
        blocks.given_back.push(block.number);
        if blocks.given_back.len() as u64 == blocks.count && blocks.file.set_len(0).is_ok() {
            blocks.given_back.clear();
            blocks.count = 0;
        }
    }

    /// Takes back the blocks `given` together. Where they are the last ones
    /// out, the file is emptied at once, and none of them is punched first:
    /// xfs and btrfs write out what they punch before they punch it, where
    /// emptying a file drops what it holds unwritten. Where they are not the
    /// last ones out, or the file can't be emptied, each goes back as
    /// [`Scratch::give_block`] takes it back, with the emptying tried again
    /// at the last one.
    pub(crate) fn give_blocks(&mut self, given: Vec<Block>) {
        if let Some(blocks) = &mut self.blocks {
            debug_assert!(given.iter().all(|block| block.number < blocks.count));
            let last = blocks.given_back.len() as u64 + given.len() as u64 == blocks.count;
            if !given.is_empty() && last && blocks.file.set_len(0).is_ok() {
                blocks.given_back.clear();
                blocks.count = 0;
                return;
            }
        }
        for block in given {
            self.give_block(block);
        }
    }

    /// Writes `data` into the block `block`, `offset` bytes from where it
    /// starts. What would go past the end of the block is refused as
    /// invalid input, and nothing of it is written.
    pub(crate) fn write_block(&self, block: &Block, offset: u64, data: &[u8]) -> io::Result<()> {
        let (file, at) = self.place(block, offset, data.len())?;
        file.write_all_at(data, at)
    }

    /// Fills `buffer` with what the block `block` has `offset` bytes from
    /// where it starts, which was written to it. What would go past the
    /// end of the block is refused as invalid input.
    pub(crate) fn read_block(&self, block: &Block, offset: u64, buffer: &mut [u8]) -> io::Result<()> {
        let (file, at) = self.place(block, offset, buffer.len())?;
        file.read_exact_at(buffer, at)
    }

    /// The file and where in it the `len` bytes are that are `offset` bytes
    /// into the block `block`. Bytes past the end of the block are those of
    /// another block, and are invalid input.
    fn place(&self, block: &Block, offset: u64, len: usize) -> io::Result<(&ScratchFile, u64)> {
        let end = offset.checked_add(len as u64);
        let start = block.number.checked_mul(self.block_size);
        let at = start.and_then(|start| start.checked_add(offset));
        match (&self.blocks, end, at) {
            (Some(blocks), Some(end), Some(at)) if end <= self.block_size => Ok((&blocks.file, at)),
            _ => Err(io::ErrorKind::InvalidInput.into()),
        }
    }

    /// Gives back the room the file system took past the end of the file
    /// for what it expected to be written there, see [`AHEAD`]. Whoever
    /// knows that the file does not grow for a while asks for this, as the
    /// sort does once its passes are over. It is a hole past the end of the
    /// file, which stays as long as it is, and it is tried as the holes of
    /// the blocks are, see [`Scratch::give_block`].
    pub(crate) fn release_past(&mut self) {
        let Some(blocks) = &mut self.blocks else {
            return;
        };
        if blocks.punch {
            let punched = blocks
                .count
                .checked_mul(self.block_size)
                .is_some_and(|end| blocks.file.punch_hole(end, AHEAD).is_ok());
            blocks.punch = punched;
        }
    }
}

/// What the tests of the users of blocks look at, and how they make the
/// blocks small.
#[cfg(test)]
impl Scratch {
    /// The same scratch space with blocks of `size` bytes instead of 1 MiB,
    /// so that a test needs few bytes for many blocks. A block that is no
    /// whole block of the file system is punched all the same, which then
    /// only writes zeroes over a part of one.
    pub(crate) fn with_block_size(mut self, size: u64) -> Scratch {
        assert!(size > 0 && self.blocks.is_none(), "{}", size);
        self.block_size = size;
        self
    }

    /// The directory for temporary files that the environment of the
    /// process names, the one scratch space without a directory makes its
    /// file in.
    pub(crate) fn directory_for_temporary_files() -> PathBuf {
        Scratch::temporary_directory(env::var_os(Scratch::TMPDIR))
    }

    /// The file that blocks are handed out of, once one was taken.
    pub(crate) fn blocks_file(&self) -> Option<&ScratchFile> {
        self.blocks.as_ref().map(|blocks| &blocks.file)
    }

    /// How many blocks were handed out of the file, used or given back.
    pub(crate) fn block_count(&self) -> u64 {
        self.blocks.as_ref().map_or(0, |blocks| blocks.count)
    }

    /// The blocks that were given back and not handed out since, the one
    /// that was given back last at the end.
    pub(crate) fn given_back_blocks(&self) -> &[u64] {
        self.blocks.as_ref().map_or(&[], |blocks| &blocks.given_back)
    }

    /// How many blocks are used: handed out, and not given back since.
    pub(crate) fn blocks_in_use(&self) -> u64 {
        self.block_count() - self.given_back_blocks().len() as u64
    }

    /// Whether a block that is given back is punched, which it is until a
    /// hole could not be punched.
    pub(crate) fn punches(&self) -> bool {
        self.blocks.as_ref().is_none_or(|blocks| blocks.punch)
    }
}

#[cfg(test)]
impl Block {
    /// The block `number`, which no scratch space handed out, for a test
    /// that needs blocks and no file. It never goes to a scratch space.
    pub(crate) fn numbered(number: u64) -> Block {
        Block { number }
    }

    /// Which block of the file it is.
    pub(crate) fn number(&self) -> u64 {
        self.number
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::faults::{inode_of, Call, Faults};
    use crate::testing::{OpenFile, TempDir};
    use rustix::io::Errno;
    use std::collections::HashMap;
    use std::ffi::OsStr;
    use std::fs;
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;
    use std::process::Command;
    use std::time::{Duration, Instant};

    /// The variable that tells the test binary, run again by
    /// [`temporary_directory_of_the_environment`], which directory the
    /// scratch space has to be in, or that there has to be none.
    const EXPECTED: &str = "UAPI16_TEST_SCRATCH_DIR";
    /// What that variable says where no directory can be opened.
    const NONE: &str = "none";

    /// The device and the inode number of the directory `scratch` makes
    /// its files in.
    fn directory_of(scratch: &Scratch) -> (u64, u64) {
        let directory = scratch.directory.as_ref().unwrap();
        let meta = fs::metadata(format!("/proc/self/fd/{}", directory.as_raw_fd())).unwrap();
        (meta.dev(), meta.ino())
    }

    /// The device and the inode number of the directory `path`.
    fn identity(path: &Path) -> (u64, u64) {
        let meta = fs::metadata(path).unwrap();
        (meta.dev(), meta.ino())
    }

    /// The directory for temporary files is the one `TMPDIR` names, and
    /// /var/tmp without one.
    #[test]
    fn temporary_directories() {
        let directory = |tmpdir: Option<&str>| Scratch::temporary_directory(tmpdir.map(OsString::from));
        assert_eq!(directory(None), Path::new("/var/tmp"));
        assert_eq!(directory(Some("")), Path::new("/var/tmp"));
        assert_eq!(directory(Some("/tmp")), Path::new("/tmp"));
        assert_eq!(directory(Some("relative/dir")), Path::new("relative/dir"));
    }

    /// Scratch space next to a manifest makes its file in the directory it
    /// was given, without a name, once the first block is taken.
    #[test]
    fn beside_a_manifest() {
        let tmp = TempDir::new("scratch-beside");
        let directory = ScratchFile::open_directory(&tmp.0).unwrap();
        let mut scratch = Scratch::beside(directory.into());
        assert_eq!(directory_of(&scratch), identity(&tmp.0));
        assert!(scratch.blocks_file().is_none());
        let (first, second) = (scratch.take_block().unwrap(), scratch.take_block().unwrap());
        scratch.write_block(&first, 0, b"first").unwrap();
        scratch.write_block(&second, 0, b"second").unwrap();
        let mut read = [0; 5];
        scratch.read_block(&first, 0, &mut read).unwrap();
        assert_eq!(&read, b"first");
        assert_eq!(fs::read_dir(&tmp.0).unwrap().count(), 0);
        assert_eq!(directory_of(&scratch), identity(&tmp.0));
    }

    /// What the error of scratch space for temporary files says of the
    /// directory that the environment names, which can't be used.
    fn unusable_here() -> String {
        match env::var_os(Scratch::TMPDIR).filter(|tmpdir| !tmpdir.is_empty()) {
            Some(tmpdir) => format!(
                "the directory TMPDIR names, '{}', cannot be used",
                Path::new(&tmpdir).display()
            ),
            None => "TMPDIR names no directory, and '/var/tmp' cannot be used".to_string(),
        }
    }

    /// Scratch space beside a manifest on a file system without O_TMPFILE
    /// makes no file with a name there, which others could open, and the
    /// signed part of the manifest would be what they write into it. Its
    /// file goes to the directory for temporary files, as for scratch
    /// space that was given no directory. There it is made without a name
    /// where that directory has O_TMPFILE, and with a name it loses at once
    /// where it has none. Where the file system there doesn't keep that
    /// file to its owner, the file is refused, with an error that names the
    /// directory. The test takes O_TMPFILE away from the directories and
    /// fakes what the check of a file with a name sees, and it is skipped
    /// where the directory for temporary files can't be opened.
    #[test]
    fn beside_a_manifest_without_o_tmpfile() {
        let temporary = Scratch::directory_for_temporary_files();
        if let Err(e) = ScratchFile::open_directory(&temporary) {
            eprintln!(
                "skipping: the directory for temporary files, '{}': {}",
                temporary.display(),
                e
            );
            return;
        }
        let tmp = TempDir::new("scratch-beside-without");
        let beside = || Scratch::beside(ScratchFile::open_directory(&tmp.0).unwrap().into());
        // What the directory for temporary files has under the name `name`
        // of a scratch file, which the file lost at once: nothing.
        let lost = |name: &std::ffi::CString| fs::symlink_metadata(temporary.join(OsStr::from_bytes(name.as_bytes())));
        // Without O_TMPFILE beside the manifest.
        let faults = Faults::new();
        faults.without_tmpfile(Some(&tmp.0));
        let mut scratch = beside();
        let block = scratch.take_block().unwrap();
        scratch.write_block(&block, 0, b"data").unwrap();
        assert_eq!(directory_of(&scratch), identity(&temporary));
        assert!(OpenFile::made_in(&tmp.0).is_empty());
        assert!(faults.named().iter().all(|(inode, _)| *inode != inode_of(&tmp.0)));
        assert_eq!(faults.calls(Call::Create), 2);
        drop((block, scratch, faults));
        // Without O_TMPFILE anywhere.
        let faults = Faults::new();
        faults.without_tmpfile(None);
        let mut scratch = beside();
        let block = scratch.take_block().unwrap();
        scratch.write_block(&block, 0, b"data").unwrap();
        let mut read = [0; 4];
        scratch.read_block(&block, 0, &mut read).unwrap();
        assert_eq!(&read, b"data");
        assert_eq!(directory_of(&scratch), identity(&temporary));
        let named = faults.named();
        assert_eq!(named.len(), 1, "{:?}", named);
        assert_eq!(named[0].0, inode_of(&temporary));
        assert!(lost(&named[0].1).is_err());
        assert!(OpenFile::made_in(&tmp.0).is_empty());
        drop((block, scratch, faults));
        // Where the file system there doesn't keep the file to its owner.
        let faults = Faults::new();
        faults.without_tmpfile(None);
        faults.seen_as(None, Some(libc::S_IFREG | 0o755));
        let mut scratch = beside();
        let e = Error::from(scratch.take_block().unwrap_err());
        let said = "the file system there does not keep a file to its owner";
        assert_eq!(e.to_string(), format!("{}: {}", unusable_here(), said));
        assert_eq!(e.io_error().and_then(io::Error::raw_os_error), None);
        assert!(scratch.blocks_file().is_none());
        let named = faults.named();
        assert_eq!(named.len(), 1, "{:?}", named);
        assert!(named[0].0 == inode_of(&temporary) && lost(&named[0].1).is_err());
        assert!(fs::read_dir(&tmp.0).unwrap().next().is_none());
    }

    /// The file of the scratch space is one of the files of its manifest,
    /// by the inode and the status a walk finds for it, from when the first
    /// block makes it. Once every block is back it is emptied, and it stays
    /// open and one of the files, and the next block begins it again: no
    /// other file is made. The scratch space of another manifest has a file
    /// of its own. The file is closed with its scratch space.
    #[test]
    fn the_file_is_an_own_file() {
        let tmp = TempDir::new("scratch-own");
        let directory = ScratchFile::open_directory(&tmp.0).unwrap();
        let mut scratch = Scratch::beside(directory.into());
        assert!(OpenFile::made_in(&tmp.0).is_empty());
        const DATA: &[u8] = b"data";
        let first = scratch.take_block().unwrap();
        scratch.write_block(&first, 0, DATA).unwrap();
        let one = OpenFile::made_in(&tmp.0);
        assert_eq!(one.len(), 1);
        assert!(scratch.own_files().contains(&one[0].status).unwrap() && one[0].size == DATA.len() as u64);
        let second = scratch.take_block().unwrap();
        scratch.write_block(&second, 0, DATA).unwrap();
        let both = OpenFile::made_in(&tmp.0);
        assert_eq!(both.len(), 1);
        assert_eq!(both[0].inode, one[0].inode);
        assert_eq!(both[0].size, scratch.block_size() + DATA.len() as u64);
        // Once every block is back the file is empty, and it stays open
        // and one of the files.
        scratch.give_block(first);
        assert_eq!(OpenFile::made_in(&tmp.0)[0].size, both[0].size);
        scratch.give_block(second);
        let left = OpenFile::made_in(&tmp.0);
        assert_eq!(left.len(), 1);
        assert_eq!((left[0].inode, left[0].size), (one[0].inode, 0));
        assert!(scratch.own_files().contains(&left[0].status).unwrap());
        // The next block begins the same file again.
        let third = scratch.take_block().unwrap();
        assert_eq!(third.number(), 0);
        scratch.write_block(&third, 0, DATA).unwrap();
        let again = OpenFile::made_in(&tmp.0);
        assert_eq!(again.len(), 1);
        assert_eq!((again[0].inode, again[0].size), (one[0].inode, DATA.len() as u64));
        // The scratch space of another manifest has a file of its own, and
        // this one is none of its files.
        let mut other = Scratch::beside(ScratchFile::open_directory(&tmp.0).unwrap().into());
        assert!(!other.own_files().contains(&again[0].status).unwrap());
        let of_other = other.take_block().unwrap();
        assert_eq!(OpenFile::made_in(&tmp.0).len(), 2);
        drop((of_other, other));
        assert_eq!(OpenFile::made_in(&tmp.0).len(), 1);
        // The file is closed with its scratch space.
        drop(scratch);
        assert!(OpenFile::made_in(&tmp.0).is_empty());
    }

    /// Scratch space for temporary files opens nothing until a file is
    /// made. Then it is in the directory the environment names, or in
    /// /var/tmp, and a directory that is not there fails with its own
    /// error, which names it, instead of falling back to another one. The
    /// environment is that of a process, so the test binary runs this test
    /// again in one of its own for each case.
    #[test]
    fn temporary_directory_of_the_environment() {
        if let Some(expected) = env::var_os(EXPECTED) {
            let expected = Path::new(&expected);
            // The files this process makes in the directory are those it
            // has open there that it did not have open before: a descriptor
            // it inherited can be of a file in the directory as well.
            let inherited = if expected.is_dir() {
                OpenFile::made_in(expected)
            } else {
                Vec::new()
            };
            let made = || {
                let mut open = OpenFile::made_in(expected);
                open.retain(|file| inherited.iter().all(|other| other.inode != file.inode));
                open
            };
            let mut scratch = Scratch::temporary();
            assert!(scratch.directory.is_none());
            match scratch.take_block() {
                Ok(block) => {
                    assert_eq!(directory_of(&scratch), identity(expected));
                    // The file, which opened the directory, is one of the
                    // files of the manifest's own as well, and stays one,
                    // and open, once every block is back.
                    let first = made();
                    assert_eq!(first.len(), 1);
                    assert!(scratch.own_files().contains(&first[0].status).unwrap());
                    scratch.give_block(block);
                    let left = made();
                    assert_eq!(left.len(), 1);
                    assert_eq!((left[0].inode, left[0].size), (first[0].inode, first[0].size));
                    assert!(scratch.own_files().contains(&left[0].status).unwrap());
                }
                Err(e) => {
                    assert_eq!(expected, Path::new(NONE), "{}", e);
                    let e = Error::from(e);
                    assert_eq!(e.io_error().and_then(io::Error::raw_os_error), Some(libc::ENOENT));
                    let said = match env::var_os(Scratch::TMPDIR).filter(|tmpdir| !tmpdir.is_empty()) {
                        Some(tmpdir) => format!(
                            "the directory TMPDIR names, '{}', cannot be used",
                            Path::new(&tmpdir).display()
                        ),
                        None => "TMPDIR names no directory, and '/var/tmp' cannot be used".to_string(),
                    };
                    let enoent = io::Error::from_raw_os_error(libc::ENOENT);
                    assert_eq!(e.to_string(), format!("{}: {}", said, enoent));
                    assert!(scratch.directory.is_none());
                }
            }
            return;
        }
        let tmp = TempDir::new("scratch-environment");
        let run = |tmpdir: Option<&Path>, expected: &Path| {
            let mut test = Command::new(env::current_exe().unwrap());
            test.args(["--exact", "scratch::tests::temporary_directory_of_the_environment"]);
            test.env(EXPECTED, expected);
            match tmpdir {
                Some(tmpdir) => test.env(Scratch::TMPDIR, tmpdir),
                None => test.env_remove(Scratch::TMPDIR),
            };
            let output = test.output().unwrap();
            assert!(output.status.success(), "{:?} {:?}: {:?}", tmpdir, expected, output);
        };
        run(Some(&tmp.0), &tmp.0);
        run(Some(&tmp.0.join("missing")), Path::new(NONE));
        // Without the variable, and with an empty one, /var/tmp, where
        // there is one that takes files.
        let var_tmp = Path::new(Scratch::VAR_TMP);
        let expected = match ScratchFile::open_directory(var_tmp) {
            Ok(directory) if ScratchFile::create_in(directory.as_fd(), &mut OwnFiles::default()).is_ok() => var_tmp,
            Ok(_) => {
                eprintln!("skipping /var/tmp, which takes no files");
                return;
            }
            Err(_) => Path::new(NONE),
        };
        run(None, expected);
        run(Some(Path::new("")), expected);
    }

    /// Hands out blocks of the size of a block of the file system in the
    /// directory `dir`, and checks what scratch space promises of them.
    /// Returns whether the file system punched the blocks given back.
    fn blocks_in(dir: &Path) -> bool {
        let directory: Arc<OwnedFd> = ScratchFile::open_directory(dir).unwrap().into();
        // The size of a block of the file system, as a file of its own
        // that is closed right away says it.
        let probe = ScratchFile::create_in(directory.as_fd(), &mut OwnFiles::default()).unwrap();
        let size = probe.block_size().unwrap();
        drop(probe);
        let mut scratch = Scratch::beside(directory).with_block_size(size);
        // The holes that are tried are counted.
        let faults = Faults::new();
        assert!(scratch.blocks_file().is_none());
        let blocks: Vec<Block> = (0..4).map(|_| scratch.take_block().unwrap()).collect();
        assert_eq!(blocks.iter().map(Block::number).collect::<Vec<_>>(), [0, 1, 2, 3]);
        let made = OpenFile::made_in(dir);
        assert_eq!(made.len(), 1);
        assert!(scratch.own_files().contains(&made[0].status).unwrap());
        // A block holds what was written into it, and nothing else.
        let data = |number: u64| -> Vec<u8> { (0..size).map(|at| ((at + number) % 251) as u8 + 1).collect() };
        for block in &blocks {
            scratch.write_block(block, 0, &data(block.number())).unwrap();
        }
        let mut read = vec![0; usize::try_from(size).unwrap()];
        for block in &blocks {
            scratch.read_block(block, 0, &mut read).unwrap();
            assert!(read == data(block.number()));
        }
        // What goes past the end of a block is another block's, and is
        // refused. It writes nothing anywhere.
        scratch.write_block(&blocks[0], size - 2, b"ab").unwrap();
        scratch.read_block(&blocks[0], size - 2, &mut read[..2]).unwrap();
        assert_eq!(&read[..2], b"ab");
        for (offset, len) in [(size - 1, 2), (size, 1), (u64::MAX, 1)] {
            let refused = scratch.write_block(&blocks[1], offset, &vec![9; len]).unwrap_err();
            assert_eq!(refused.kind(), io::ErrorKind::InvalidInput);
            let refused = scratch.read_block(&blocks[1], offset, &mut read[..len]).unwrap_err();
            assert_eq!(refused.kind(), io::ErrorKind::InvalidInput);
        }
        for number in [1, 2] {
            scratch.read_block(&blocks[number], 0, &mut read).unwrap();
            assert!(read == data(number as u64));
        }
        // A block that is given back is a hole where the file system
        // punches one, and it is handed out again before the file grows,
        // the one given back last first.
        let [zero, one, two, three] = <[Block; 4]>::try_from(blocks).unwrap();
        scratch.give_block(one);
        let punched = scratch.punches();
        assert_eq!(faults.calls(Call::Punch), 1);
        let mut hole = vec![0xff; read.len()];
        scratch.blocks_file().unwrap().read_exact_at(&mut hole, size).unwrap();
        assert_eq!(hole.iter().all(|&byte| byte == 0), punched);
        let again = scratch.take_block().unwrap();
        assert_eq!((again.number(), scratch.block_count()), (1, 4));
        scratch.give_block(two);
        scratch.give_block(three);
        assert_eq!(scratch.given_back_blocks(), [2, 3]);
        let (four, five) = (scratch.take_block().unwrap(), scratch.take_block().unwrap());
        assert_eq!((four.number(), five.number(), scratch.block_count()), (3, 2, 4));
        let six = scratch.take_block().unwrap();
        assert_eq!((six.number(), scratch.block_count()), (4, 5));
        // Once every block is back, the file is empty, and the next block
        // begins it again.
        for block in [zero, again, four, five] {
            scratch.give_block(block);
            assert!(scratch.blocks_file().unwrap().metadata().unwrap().len() > 0);
        }
        assert_eq!(scratch.blocks_in_use(), 1);
        scratch.give_block(six);
        let file = scratch.blocks_file().unwrap();
        assert_eq!((file.metadata().unwrap().len(), scratch.block_count()), (0, 0));
        assert!(scratch.given_back_blocks().is_empty());
        let first = scratch.take_block().unwrap();
        assert_eq!(first.number(), 0);
        scratch.write_block(&first, 0, b"x").unwrap();
        let open = OpenFile::made_in(dir);
        assert_eq!(open.len(), 1);
        assert!(open.iter().any(|file| file.inode == made[0].inode && file.size == 1));
        scratch.give_block(first);
        // The room past the end of the file is tried as the blocks are.
        scratch.release_past();
        assert_eq!(scratch.punches(), punched);
        // Where the first hole could not be punched, no other one was tried
        // since: not those of the eight blocks that came back after it, nor
        // the room past the end.
        assert_eq!(faults.calls(Call::Punch), if punched { 10 } else { 1 });
        // Nothing has a name in the directory.
        assert_eq!(fs::read_dir(dir).unwrap().count(), 0);
        punched
    }

    /// Scratch space hands out blocks of one file, which the first block
    /// makes. Every block is another one until it is given back, and holds
    /// what was written into it. A block that is given back is a hole where
    /// the file system punches holes, and it is handed out again, the one
    /// that was given back last first, before the file grows. Once every
    /// block is back, the file is empty, and the next block begins it
    /// again.
    #[test]
    fn blocks_of_one_file() {
        let tmp = TempDir::new("scratch-blocks");
        if !blocks_in(&tmp.0) {
            eprintln!("skipping the holes: the temporary directory cannot punch them");
        }
    }

    /// The variable that names a directory of a file system that cannot
    /// punch holes, in which the test binary runs [`blocks_without_holes`]
    /// again.
    const NO_HOLES_DIR: &str = "UAPI16_TEST_SCRATCH_NO_HOLES_DIR";

    /// Where no hole can be punched, a block that is given back keeps what
    /// was written into it, and the first hole that fails is the last one
    /// that is tried. Its block is handed out again before the file grows
    /// all the same, and the file is empty once every block is back. The
    /// test binary runs this test again with its directory on a ramfs,
    /// which cannot punch holes, and it is skipped where that cannot be
    /// mounted.
    #[test]
    fn blocks_without_holes() {
        let Some(dir) = env::var_os(NO_HOLES_DIR) else {
            let tmp = TempDir::new("scratch-no-holes");
            tmp.rerun_on("ramfs", None, "scratch::tests::blocks_without_holes", NO_HOLES_DIR);
            return;
        };
        assert!(!blocks_in(Path::new(&dir)));
    }

    /// Blocks that go back together and are the last ones out empty the
    /// file, and none of them is punched. Blocks that go back together while
    /// others are out are punched one after the other, where the file system
    /// punches holes, and so are the last ones out where the file can't be
    /// emptied: then each goes back as with give_block(), whose emptying at
    /// the last one goes through.
    #[test]
    fn blocks_given_back_together() {
        let tmp = TempDir::new("scratch-together");
        let directory = ScratchFile::open_directory(&tmp.0).unwrap();
        let mut scratch = Scratch::beside(directory.into()).with_block_size(4096);
        let faults = Faults::new();
        // Blocks that hold something.
        let take = |scratch: &mut Scratch, count: usize| -> Vec<Block> {
            (0..count)
                .map(|_| {
                    let block = scratch.take_block().unwrap();
                    scratch.write_block(&block, 0, b"data").unwrap();
                    block
                })
                .collect()
        };
        let len = |scratch: &Scratch| scratch.blocks_file().unwrap().metadata().unwrap().len();
        let blocks = take(&mut scratch, 8);
        scratch.give_blocks(blocks);
        assert_eq!(faults.calls(Call::Punch), 0);
        assert_eq!((len(&scratch), scratch.block_count()), (0, 0));
        // Five of eight, and then the other three.
        let mut blocks = take(&mut scratch, 8);
        let rest = blocks.split_off(5);
        scratch.give_blocks(blocks);
        let punched = scratch.punches();
        assert_eq!(faults.calls(Call::Punch), if punched { 5 } else { 1 });
        assert_eq!(scratch.given_back_blocks().len(), 5);
        assert!(len(&scratch) > 0);
        let punches = faults.calls(Call::Punch);
        scratch.give_blocks(rest);
        assert_eq!(faults.calls(Call::Punch), punches);
        assert_eq!((len(&scratch), scratch.block_count()), (0, 0));
        assert!(scratch.given_back_blocks().is_empty());
        // The last ones out, but the file can't be emptied.
        let blocks = take(&mut scratch, 4);
        let (punches, truncates) = (faults.calls(Call::Punch), faults.calls(Call::Truncate));
        faults.fail(Call::Truncate, truncates + 1, Errno::IO);
        scratch.give_blocks(blocks);
        assert!(faults.failed());
        assert_eq!(faults.calls(Call::Truncate), truncates + 2);
        assert_eq!(faults.calls(Call::Punch) - punches, if punched { 4 } else { 0 });
        assert_eq!((len(&scratch), scratch.block_count()), (0, 0));
        assert!(scratch.given_back_blocks().is_empty());
    }

    /// A number that is as good as random, from the number `seed`.
    fn mix(seed: u64) -> u64 {
        let mut x = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^ (x >> 31)
    }

    /// Numbers that are as good as random, from the seed it is made with.
    struct Random(u64);

    impl Random {
        /// The next number, below `bound`, which is not 0.
        fn below(&mut self, bound: u64) -> u64 {
            self.0 = mix(self.0);
            self.0 % bound
        }
    }

    /// The sizes of the blocks the tests hand out: one smaller than most
    /// writes of the sort, one that is no power of two, a block of most
    /// file systems, and the one of the builder.
    const BLOCK_SIZES: [u64; 4] = [64, 100, 4096, BLOCK_SIZE];

    /// Scratch space in the directory `tmp` with blocks of `size` bytes.
    fn scratch_with(tmp: &TempDir, size: u64) -> Scratch {
        Scratch::beside(ScratchFile::open_directory(&tmp.0).unwrap().into()).with_block_size(size)
    }

    /// A block a user of [`random_blocks`] has, and what was written into
    /// it: the bytes by where they are in the block, and where each write
    /// went.
    struct Held {
        block: Block,
        bytes: HashMap<u64, u8>,
        writes: Vec<(u64, usize)>,
    }

    /// A run of [`random_blocks`]: what its users have, and what scratch
    /// space is to have done, how many blocks it handed out of its file and
    /// which ones it has back, the one given back last at the end. Where a
    /// call of the file fails, `faults` says which kind of call it is.
    struct BlockRun<'a> {
        scratch: &'a mut Scratch,
        faults: Option<(&'a Faults, Call)>,
        users: Vec<Vec<Held>>,
        count: u64,
        given_back: Vec<u64>,
    }

    impl BlockRun<'_> {
        /// Whether the call of the kind `call` failed that `faults` makes
        /// fail, where it had not before: `before` says whether it had.
        fn failed_now(faults: Option<(&Faults, Call)>, before: bool, call: Call) -> bool {
            faults.is_some_and(|(faults, failing)| failing == call && !before && faults.failed())
        }

        /// Whether the call failed that `faults` makes fail.
        fn failed(faults: Option<(&Faults, Call)>) -> bool {
            faults.is_some_and(|(faults, _)| faults.failed())
        }

        /// The user `user` takes a block. Only the file can fail to be
        /// made, and then nothing has changed and the next try makes it.
        fn take(&mut self, user: usize) {
            let before = BlockRun::failed(self.faults);
            let block = self.scratch.take_block().or_else(|e| {
                assert!(BlockRun::failed_now(self.faults, before, Call::Create), "{}", e);
                assert!(self.scratch.blocks_file().is_none());
                self.scratch.take_block()
            });
            let block = block.unwrap();
            let expected = self.given_back.pop().unwrap_or_else(|| {
                self.count += 1;
                self.count - 1
            });
            assert_eq!(block.number(), expected);
            let held = self.users.iter().flatten();
            assert!(held.clone().all(|held| held.block.number() != expected));
            self.users[user].push(Held {
                block,
                bytes: HashMap::new(),
                writes: Vec::new(),
            });
        }

        /// The user `user` gives its block `index` back. Once every block
        /// is back the file is empty, unless emptying it failed, which
        /// leaves every block in the file, given back.
        fn give(&mut self, user: usize, index: usize) {
            let held = self.users[user].swap_remove(index);
            let number = held.block.number();
            let before = BlockRun::failed(self.faults);
            self.scratch.give_block(held.block);
            self.given_back.push(number);
            if self.given_back.len() as u64 == self.count {
                let file = self.scratch.blocks_file().unwrap();
                let len = file.metadata().unwrap().len();
                if BlockRun::failed_now(self.faults, before, Call::Truncate) {
                    assert_eq!(self.scratch.blocks_in_use(), 0);
                } else {
                    assert_eq!(len, 0);
                    (self.count, self.given_back) = (0, Vec::new());
                }
            }
        }

        /// The user `user` writes bytes `random` picks into its block
        /// `index`. A write that fails leaves the blocks as they were and
        /// goes through when it is tried again.
        fn write(&mut self, random: &mut Random, user: usize, index: usize) {
            let size = self.scratch.block_size();
            let offset = random.below(size);
            let len = 1 + random.below((size - offset).min(300)) as usize;
            let data: Vec<u8> = (0..len).map(|_| random.below(256) as u8).collect();
            let held = &mut self.users[user][index];
            let before = BlockRun::failed(self.faults);
            if let Err(e) = self.scratch.write_block(&held.block, offset, &data) {
                assert!(BlockRun::failed_now(self.faults, before, Call::Write), "{}", e);
                self.scratch.write_block(&held.block, offset, &data).unwrap();
            }
            for (at, byte) in (offset..).zip(data) {
                held.bytes.insert(at, byte);
            }
            held.writes.push((offset, len));
        }

        /// The user `user` reads a part of what it wrote into its block
        /// `index`, which `random` picks, and finds what it wrote last
        /// there. A read that fails goes through when it is tried again.
        fn read(&mut self, random: &mut Random, user: usize, index: usize) {
            let held = &self.users[user][index];
            if held.writes.is_empty() {
                return;
            }
            let (offset, len) = held.writes[random.below(held.writes.len() as u64) as usize];
            let start = random.below(len as u64);
            let mut read = vec![0; 1 + random.below(len as u64 - start) as usize];
            let before = BlockRun::failed(self.faults);
            if let Err(e) = self.scratch.read_block(&held.block, offset + start, &mut read) {
                assert!(BlockRun::failed_now(self.faults, before, Call::Read), "{}", e);
                self.scratch.read_block(&held.block, offset + start, &mut read).unwrap();
            }
            for (at, byte) in (offset + start..).zip(read) {
                assert_eq!(held.bytes[&at], byte, "{} in block {}", at, held.block.number());
            }
        }

        /// The user `user` writes and reads past the end of its block
        /// `index`, which is refused before anything is read or written.
        fn refused(&mut self, user: usize, index: usize) {
            let size = self.scratch.block_size();
            let held = &self.users[user][index];
            let refused = self.scratch.write_block(&held.block, size - 1, &[1, 2]).unwrap_err();
            assert_eq!(refused.kind(), io::ErrorKind::InvalidInput);
            let refused = self.scratch.read_block(&held.block, size, &mut [0]).unwrap_err();
            assert_eq!(refused.kind(), io::ErrorKind::InvalidInput);
        }

        /// Checks that scratch space did what it is to have done, and that
        /// its file is no longer than its blocks.
        fn check(&self) {
            assert_eq!(self.scratch.block_count(), self.count);
            assert_eq!(self.scratch.given_back_blocks(), self.given_back);
            if let Some(file) = self.scratch.blocks_file() {
                let len = file.metadata().unwrap().len();
                assert!(len <= self.count * self.scratch.block_size(), "{} {}", len, self.count);
            }
        }
    }

    /// Has `users` users take blocks of `scratch`, write into them, read
    /// what they wrote and give them back, `turns` times, as the seed
    /// `seed` picks, and holds what scratch space does against what it
    /// promises: no block goes to two users at once, a block that was given
    /// back is handed out again before the file grows, the one that was
    /// given back last first, a read finds what was written last, and what
    /// goes past the end of a block is refused. Once every block is back,
    /// the file is empty.
    ///
    /// Where `faults` makes a call of the file fail, what failed leaves the
    /// blocks as they were, and goes through when it is tried again. A
    /// punch that fails is the last one that is tried, and an emptying that
    /// fails leaves every block in the file, given back.
    fn random_blocks(scratch: &mut Scratch, seed: u64, users: usize, turns: usize, faults: Option<(&Faults, Call)>) {
        let mut random = Random(seed);
        let mut run = BlockRun {
            scratch,
            faults,
            users: (0..users).map(|_| Vec::new()).collect(),
            count: 0,
            given_back: Vec::new(),
        };
        for _ in 0..turns {
            let user = random.below(users as u64) as usize;
            let has = run.users[user].len() as u64;
            let what = random.below(100);
            if has == 0 || what < 20 {
                run.take(user);
            } else {
                let index = random.below(has) as usize;
                match what {
                    20..35 => run.give(user, index),
                    35..65 => run.write(&mut random, user, index),
                    65..95 => run.read(&mut random, user, index),
                    95..98 => run.refused(user, index),
                    _ => run.scratch.release_past(),
                }
            }
            run.check();
        }
        // Every block back, in an order that is as good as random.
        while let Some(user) = (0..users).find(|&user| !run.users[user].is_empty()) {
            let index = random.below(run.users[user].len() as u64) as usize;
            run.give(user, index);
            run.check();
        }
        assert_eq!(run.scratch.blocks_in_use(), 0);
    }

    /// Runs of [`random_blocks`] with many seeds, with every size of block
    /// and one to four users.
    #[test]
    fn blocks_against_a_model() {
        let tmp = TempDir::new("scratch-model");
        for seed in 0..400 {
            let size = BLOCK_SIZES[seed as usize % BLOCK_SIZES.len()];
            random_blocks(&mut scratch_with(&tmp, size), seed, 1 + seed as usize % 4, 600, None);
        }
        assert_eq!(fs::read_dir(&tmp.0).unwrap().count(), 0);
    }

    /// The errors a call of a scratch file fails with in the tests: one of
    /// the device, one of a file system that is full, and one of a file
    /// that is as long as it can get, which FAT has at 4 GiB.
    const ERRNOS: [Errno; 3] = [Errno::IO, Errno::NOSPC, Errno::FBIG];

    /// Every call of the file of the blocks fails once, in a run of
    /// [`random_blocks`] each, for every call such a run makes: the one
    /// that makes the file, every read and every write, every punch and
    /// every emptying. What failed leaves the blocks as they were, see
    /// [`random_blocks`], and once every block is back none is in use and
    /// the file is empty, unless emptying it failed.
    #[test]
    fn failed_calls_of_blocks() {
        let tmp = TempDir::new("scratch-faults");
        let mut failed = 0;
        for (seed, size) in [(1, 64), (2, 4096)] {
            let calls = {
                let faults = Faults::new();
                random_blocks(&mut scratch_with(&tmp, size), seed, 3, 300, None);
                Call::ALL.map(|call| faults.calls(call))
            };
            assert!(calls.iter().all(|&count| count > 0), "{:?}", calls);
            for (call, count) in Call::ALL.into_iter().zip(calls) {
                for nth in 1..=count {
                    let faults = Faults::new();
                    faults.fail(call, nth, ERRNOS[nth as usize % ERRNOS.len()]);
                    random_blocks(&mut scratch_with(&tmp, size), seed, 3, 300, Some((&faults, call)));
                    assert!(faults.failed(), "{:?} {}", call, nth);
                    failed += 1;
                }
            }
        }
        eprintln!("failed_calls_of_blocks: {} calls failed, one in each run", failed);
    }

    /// The variable that says for how many seconds the soak tests run, of
    /// this module and of the sort.
    const SOAK: &str = "UAPI16_TEST_SOAK_SECONDS";

    /// Says which seed a run had where it failed.
    struct Seed(u64);

    impl Drop for Seed {
        fn drop(&mut self) {
            if std::thread::panicking() {
                eprintln!("the run with the seed {} failed", self.0);
            }
        }
    }

    /// Runs of [`random_blocks`] whose seeds, sizes of blocks, numbers of
    /// users and turns, and failures are as good as random, half of them
    /// with a call that fails, for as many seconds as the variable says.
    /// It is skipped without it.
    #[test]
    fn soak() {
        let Some(seconds) = env::var(SOAK).ok() else {
            eprintln!("skipping: {} says for how many seconds to run", SOAK);
            return;
        };
        let seconds: u64 = seconds.parse().unwrap();
        let tmp = TempDir::new("scratch-soak");
        let started = Instant::now();
        let first = mix(u64::from(started.elapsed().subsec_nanos()) ^ u64::from(std::process::id()));
        let mut random = Random(first);
        let (mut runs, mut failed) = (0u64, 0u64);
        while started.elapsed() < Duration::from_secs(seconds) {
            let seed = random.below(u64::MAX);
            let _seed = Seed(seed);
            let mut picks = Random(seed);
            let size = BLOCK_SIZES[picks.below(BLOCK_SIZES.len() as u64) as usize];
            let users = 1 + picks.below(4) as usize;
            let turns = 1 + picks.below(3000) as usize;
            let faults = Faults::new();
            let failing = (picks.below(2) == 0).then(|| Call::ALL[picks.below(5) as usize]);
            if let Some(call) = failing {
                let errno = ERRNOS[picks.below(3) as usize];
                faults.fail(call, 1 + picks.below(400), errno);
            }
            let failing = failing.map(|call| (&faults, call));
            random_blocks(&mut scratch_with(&tmp, size), seed, users, turns, failing);
            (runs, failed) = (runs + 1, failed + u64::from(faults.failed()));
        }
        eprintln!(
            "soak: {} runs of blocks in {} s, {} of them with a call that failed, from the seed {}",
            runs, seconds, failed, first
        );
    }

    /// The scratch space of a manifest can go to another thread.
    #[test]
    fn send() {
        fn send<T: Send>() {}
        send::<Scratch>();
    }
}
