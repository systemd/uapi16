// SPDX-License-Identifier: LGPL-2.1-or-later
//! Where a manifest that is being built keeps what it cannot keep in
//! memory: in files without names, which are made when they are first
//! needed. A manifest of a small tree never needs one, and nothing is
//! opened for it.
//!
//! A manifest that is created as a file keeps them in the directory it is
//! created in, which has the room for the manifest as well, through the
//! descriptor the file has of that directory. Any other keeps them in the
//! directory `TMPDIR` names, and in /var/tmp where that names none: /tmp is
//! often memory, and what goes here is what did not fit into memory. A
//! `TMPDIR` that is set is used as it is, also where it is in memory, which
//! is its user's choice.
//!
//! Either directory can be in a tree the manifest lists, and a file
//! system can show a file without a name in its directory all the same. So
//! every scratch file is one of the files of the manifest's own, which a
//! walk passes over, and it stays open with them once it is given back, see
//! [`OwnFiles`]. A file that was given back is handed out again before a
//! new one is made. So no more files are made than are used at one time.
//!
//! A file is handed out whole, see [`Scratch::hand_out`], or in blocks of
//! 1 MiB of one file, which the first block makes, see
//! [`Scratch::take_block`]. Whoever takes a block has it to itself until
//! it gives it back, and writes what it reads of it first. A block that is
//! given back is punched, which gives its room back to the file system
//! where it can do that, and it is handed out again before the file grows.
//! So the file is never longer than the most blocks that were used at one
//! time, also where no hole can be punched. Once every block is back, the
//! file is emptied, which gives back the room of the blocks that were not
//! punched as well, and the next block that is taken begins it again.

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
/// scratch files are made in, the files of the manifest's own, which they
/// are among, and the file it hands out in blocks.
#[derive(Debug)]
pub(crate) struct Scratch {
    /// The directory, if it was given or if a file was made already. One
    /// that was given is shared with whoever gave it.
    directory: Option<Arc<OwnedFd>>,
    /// The files the manifest made itself and has open. Every file made
    /// here is one of them, and they keep it open and hand it out again
    /// once it was given back.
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
    /// in, which the new file keeps open as well.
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
    /// scratch files among them open, until this scratch space is dropped.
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

    /// Hands out a scratch file, which is empty, and one of the files of
    /// the manifest's own: one that was made here and given back since, if
    /// there is one, and a new one otherwise. A file that could not be
    /// emptied when it was given back is not handed out again. The first
    /// file in the directory for temporary files opens the directory, and
    /// where it can't be opened or the file can't be made in it, the error
    /// says which directory it is.
    pub(crate) fn hand_out(&mut self) -> io::Result<ScratchFile> {
        if let Some(file) = self.own.hand_out() {
            return Ok(file);
        }
        if let Some(directory) = &self.directory {
            return ScratchFile::create_in(directory.as_fd(), &mut self.own);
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

    /// Takes back the scratch file `file`, which was made here and which
    /// whoever had it is done with. It is emptied, which gives its room
    /// back, and handed out again before a new file is made. A file that is
    /// dropped instead is left as it is, and is closed with the others.
    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "the table of the hard links was the last user")
    )]
    pub(crate) fn take_back(&mut self, file: ScratchFile) {
        self.own.take_back(file);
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
    /// otherwise. The first block makes the file, as [`Scratch::hand_out`]
    /// makes one, and fails as that fails. Nothing else fails here: a block
    /// past the end of the file is there once it is written.
    pub(crate) fn take_block(&mut self) -> io::Result<Block> {
        let blocks = match self.blocks.take() {
            Some(blocks) => blocks,
            None => Blocks {
                file: self.hand_out()?,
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
    use crate::sys::faults::{Call, Faults};
    use crate::testing::{OpenFile, TempDir};
    use crate::tree::InodeId;
    use rustix::io::Errno;
    use std::collections::{HashMap, HashSet};
    use std::fs;
    use std::os::fd::AsRawFd;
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

    /// Scratch space next to a manifest makes its files in the directory
    /// it was given, without a name, and every file is a new one.
    #[test]
    fn beside_a_manifest() {
        let tmp = TempDir::new("scratch-beside");
        let directory = ScratchFile::open_directory(&tmp.0).unwrap();
        let mut scratch = Scratch::beside(directory.into());
        assert_eq!(directory_of(&scratch), identity(&tmp.0));
        let first = scratch.hand_out().unwrap();
        let second = scratch.hand_out().unwrap();
        first.write_all_at(b"first", 0).unwrap();
        second.write_all_at(b"second", 0).unwrap();
        let mut read = [0; 5];
        first.read_exact_at(&mut read, 0).unwrap();
        assert_eq!(&read, b"first");
        assert_eq!(fs::read_dir(&tmp.0).unwrap().count(), 0);
        assert_eq!(directory_of(&scratch), identity(&tmp.0));
    }

    /// Every file of the scratch space is one of the files of its manifest,
    /// by the inode and the status a walk finds for it. One that is given
    /// back is emptied, and it stays open and one of them until the scratch
    /// space is dropped. Then it is closed. Until then it is handed out
    /// again, empty, before a new file is made.
    #[test]
    fn files_are_own_files() {
        let tmp = TempDir::new("scratch-own");
        let directory = ScratchFile::open_directory(&tmp.0).unwrap();
        let mut scratch = Scratch::beside(directory.into());
        assert!(OpenFile::made_in(&tmp.0).is_empty());
        const DATA: &[u8] = b"data";
        let first = scratch.hand_out().unwrap();
        first.write_all_at(DATA, 0).unwrap();
        let one = OpenFile::made_in(&tmp.0);
        assert_eq!(one.len(), 1);
        let own = scratch.own_files();
        assert!(own.contains(&one[0].status).unwrap() && one[0].size == DATA.len() as u64);
        let second = scratch.hand_out().unwrap();
        second.write_all_at(DATA, 0).unwrap();
        let both = OpenFile::made_in(&tmp.0);
        assert_eq!(both.len(), 2);
        let own = scratch.own_files();
        assert!(both.iter().all(|file| own.contains(&file.status).unwrap()));
        scratch.take_back(first);
        let mut left = OpenFile::made_in(&tmp.0);
        left.sort_by_key(|file| file.size);
        assert_eq!(left.len(), 2);
        assert_eq!((left[0].inode, left[0].size), (one[0].inode, 0));
        assert_eq!(left[1].size, DATA.len() as u64);
        let own = scratch.own_files();
        assert!(left.iter().all(|file| own.contains(&file.status).unwrap()));
        scratch.take_back(second);
        let left = OpenFile::made_in(&tmp.0);
        assert_eq!(left.len(), 2);
        let own = scratch.own_files();
        assert!(left
            .iter()
            .all(|file| file.size == 0 && own.contains(&file.status).unwrap()));
        // The two that were given back are handed out again before a new
        // file is made, which the next one is.
        let inodes = |files: &[OpenFile]| -> HashSet<InodeId> { files.iter().map(|file| file.inode).collect() };
        let (third, fourth) = (scratch.hand_out().unwrap(), scratch.hand_out().unwrap());
        third.write_all_at(DATA, 0).unwrap();
        let mut open = OpenFile::made_in(&tmp.0);
        open.sort_by_key(|file| file.size);
        assert_eq!(inodes(&open), inodes(&left));
        assert_eq!((open[0].size, open[1].size), (0, DATA.len() as u64));
        let fifth = scratch.hand_out().unwrap();
        let made = OpenFile::made_in(&tmp.0);
        assert_eq!(made.len(), 3);
        let own = scratch.own_files();
        assert!(made.iter().all(|file| own.contains(&file.status).unwrap()));
        // The scratch space of another manifest has files of its own, and
        // hands out none of these.
        let mut other = Scratch::beside(ScratchFile::open_directory(&tmp.0).unwrap().into());
        assert!(made
            .iter()
            .all(|file| !other.own_files().contains(&file.status).unwrap()));
        scratch.take_back(third);
        let of_other = other.hand_out().unwrap();
        assert_eq!(OpenFile::made_in(&tmp.0).len(), 4);
        drop((of_other, other));
        assert_eq!(inodes(&OpenFile::made_in(&tmp.0)), inodes(&made));
        // A file that is still used outlives its scratch space, which
        // closes the others.
        drop(fourth);
        drop(scratch);
        assert_eq!(OpenFile::made_in(&tmp.0).len(), 1);
        drop(fifth);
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
            match scratch.hand_out() {
                Ok(file) => {
                    assert_eq!(directory_of(&scratch), identity(expected));
                    // The first file, which opened the directory, is one of
                    // the files of the manifest's own as well, and stays
                    // one, and open, once it is given back.
                    let first = made();
                    assert_eq!(first.len(), 1);
                    assert!(scratch.own_files().contains(&first[0].status).unwrap());
                    scratch.take_back(file);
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
        let mut scratch = Scratch::beside(directory);
        // A file that was given back whole is the one the blocks are in.
        let whole = scratch.hand_out().unwrap();
        let size = whole.block_size().unwrap();
        scratch.take_back(whole);
        let made = OpenFile::made_in(dir);
        assert_eq!(made.len(), 1);
        let mut scratch = scratch.with_block_size(size);
        assert!(scratch.blocks_file().is_none());
        let blocks: Vec<Block> = (0..4).map(|_| scratch.take_block().unwrap()).collect();
        assert_eq!(blocks.iter().map(Block::number).collect::<Vec<_>>(), [0, 1, 2, 3]);
        let open = OpenFile::made_in(dir);
        assert_eq!((open.len(), open[0].inode), (1, made[0].inode));
        assert!(scratch.own_files().contains(&open[0].status).unwrap());
        // A file handed out whole from now on is another one.
        let other = scratch.hand_out().unwrap();
        assert_eq!(OpenFile::made_in(dir).len(), 2);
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
        assert_eq!(open.len(), 2);
        assert!(open.iter().any(|file| file.inode == made[0].inode && file.size == 1));
        scratch.give_block(first);
        // The room past the end of the file is tried as the blocks are.
        scratch.release_past();
        assert_eq!(scratch.punches(), punched);
        // Nothing has a name in the directory.
        assert_eq!(fs::read_dir(dir).unwrap().count(), 0);
        drop(other);
        punched
    }

    /// Scratch space hands out blocks of one file, which the first block
    /// makes, or which is a file that was given back whole. Every block is
    /// another one until it is given back, and holds what was written into
    /// it. A block that is given back is a hole where the file system
    /// punches holes, and it is handed out again, the one that was given
    /// back last first, before the file grows. Once every block is back,
    /// the file is empty, and the next block begins it again.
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
