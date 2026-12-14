// SPDX-License-Identifier: LGPL-2.1-or-later
//! A new file that gets its name only once all of it is written: the OUT of
//! sign. It does what NewFile of uapi16 does for the new file of
//! generate, behind ManifestOptions::create_at(), in fewer steps. The
//! library has no public API for it, and sign writes the signed part of IN
//! byte for byte, which a writer of the library doesn't.
//!
//! The file is made without a name, with O_TMPFILE, in the directory it
//! goes into, and linked to its name at the end, which fails where
//! something has the name by then. Where the file system has no O_TMPFILE,
//! as FAT has none, the file has a name nobody can guess there until it is
//! renamed to its own with RENAME_NOREPLACE, or linked to it where the file
//! system has no RENAME_NOREPLACE either. Both names are those generate
//! gives its new file. Whatever fails before the file has its name leaves
//! nothing behind, and so does a run that is killed then, but for the name
//! nobody can guess where the file has one.

use std::collections::hash_map::RandomState;
use std::ffi::{CStr, CString};
use std::fs::File;
use std::hash::BuildHasher;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use rustix::fs::{AtFlags, Mode, OFlags, RenameFlags, StatxFlags, CWD};
use rustix::io::{retry_on_intr, Errno};

/// A file that gets its name in its directory once all of it is written, see
/// [`NewFile::create`] and [`NewFile::finish`]. One that is dropped before
/// leaves nothing behind.
pub(crate) struct NewFile {
    /// The directory the file goes into, which every step is relative to.
    directory: OwnedFd,
    /// The name the file gets there.
    name: CString,
    /// The file, open for reading and writing.
    file: File,
    /// The name nobody can guess that the file has until it gets its own,
    /// or next to its own where a link gave it that, if it has one.
    temporary: Option<CString>,
}

impl NewFile {
    /// What a name nobody can guess starts with, as for generate.
    const PREFIX: &'static str = ".#uapi16-";
    /// How many names nobody can guess that something has are tried
    /// before giving up.
    const ATTEMPTS: u32 = 16;
    /// The access mode of the file: read and write for everybody, less
    /// what the umask takes away, as for a file File::create() makes.
    const MODE: Mode = Mode::RUSR
        .union(Mode::WUSR)
        .union(Mode::RGRP)
        .union(Mode::WGRP)
        .union(Mode::ROTH)
        .union(Mode::WOTH);

    /// A new file that gets the name `name` in the directory `dir` once all
    /// of it is written. Something that has the name already fails with
    /// EEXIST, before the file is made.
    pub(crate) fn create(dir: &Path, name: &Path) -> io::Result<NewFile> {
        let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let directory = retry_on_intr(|| rustix::fs::open(dir, flags, Mode::empty()))?;
        let name = CString::new(name.as_os_str().as_bytes()).map_err(|_| Errno::INVAL)?;
        let found = retry_on_intr(|| rustix::fs::statx(&directory, &name, AtFlags::SYMLINK_NOFOLLOW, StatxFlags::TYPE));
        match found {
            Ok(_) => return Err(Errno::EXIST.into()),
            Err(Errno::NOENT) => {}
            Err(e) => return Err(e.into()),
        }
        let (file, temporary) = match NewFile::open_unnamed(directory.as_fd()) {
            Ok(file) => (file, None),
            // A file system without O_TMPFILE, and a kernel that does not
            // know it and opens the directory for writing.
            Err(Errno::OPNOTSUPP | Errno::ISDIR) => {
                let flags = OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::RDWR | OFlags::CLOEXEC;
                let (file, temporary) = NewFile::make_temporary(directory.as_fd(), |name| {
                    rustix::fs::openat(&directory, name, flags, NewFile::MODE)
                })?;
                (file, Some(temporary))
            }
            Err(e) => return Err(e.into()),
        };
        Ok(NewFile {
            directory,
            name,
            file: File::from(file),
            temporary,
        })
    }

    /// Opens a file without a name in the directory `directory`.
    fn open_unnamed(directory: BorrowedFd<'_>) -> rustix::io::Result<OwnedFd> {
        #[cfg(test)]
        if tests::WITHOUT_TMPFILE.get() {
            return Err(Errno::OPNOTSUPP);
        }
        let flags = OFlags::TMPFILE | OFlags::RDWR | OFlags::CLOEXEC;
        retry_on_intr(|| rustix::fs::openat(directory, c".", flags, NewFile::MODE))
    }

    /// Makes something under a name nobody can guess in the directory
    /// `directory` with `make`, which fails with EEXIST where something has
    /// the name it is given, and returns it with the name.
    fn make_temporary<T>(
        directory: BorrowedFd<'_>,
        mut make: impl FnMut(&CStr) -> rustix::io::Result<T>,
    ) -> io::Result<(T, CString)> {
        // The keys of a hasher of std are random, and so is what it makes
        // of a number.
        let random = RandomState::new();
        let mut taken = 0;
        for number in 0_u64.. {
            let name = format!("{}{:016x}", NewFile::PREFIX, random.hash_one(number));
            let name = CString::new(name).expect("a formatted name has no NUL");
            match make(&name) {
                Ok(made) => return Ok((made, name)),
                Err(Errno::EXIST) => {
                    taken += 1;
                    if taken == NewFile::ATTEMPTS {
                        break;
                    }
                }
                // What was interrupted can have made the name, which
                // nobody else has: it goes, and the next one is tried.
                Err(Errno::INTR) => remove(directory, &name)?,
                Err(e) => return Err(e.into()),
            }
        }
        Err(io::Error::other("no name nobody has was found for the new file"))
    }

    /// The file, to write it.
    pub(crate) fn file(&self) -> &File {
        &self.file
    }

    /// Gives the file its name, without replacing anything: where
    /// something has the name by now, this fails with EEXIST, and the file
    /// gets none. The file is synced before it gets the name, so that the
    /// name never leads to what is not on disk, and once more after, with
    /// its directory, so that the name is on disk as well.
    pub(crate) fn finish(mut self) -> io::Result<()> {
        retry_on_intr(|| rustix::fs::fsync(&self.file))?;
        if self.temporary.is_none() {
            self.link_unnamed()?;
        } else {
            self.rename()?;
        }
        // A link leaves the name nobody can guess next to the file's own.
        // Where it can't be removed, the drop tries once more.
        if let Some(temporary) = &self.temporary {
            remove(self.directory.as_fd(), temporary)?;
            self.temporary = None;
        }
        retry_on_intr(|| rustix::fs::fsync(&self.file))?;
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let directory = retry_on_intr(|| rustix::fs::openat(&self.directory, c".", flags, Mode::empty()))?;
        Ok(retry_on_intr(|| rustix::fs::fsync(&directory))?)
    }

    /// Links the file without a name to its name. Linux before 6.10 links a
    /// descriptor only for a process that may look up any name, and fails
    /// with ENOENT for any other. Then the link procfs has for it goes to a
    /// name nobody can guess first, which has to lead to the file, and is
    /// renamed from there, as uapi16 does it.
    fn link_unnamed(&mut self) -> io::Result<()> {
        let linked = self.give_name(|| {
            #[cfg(test)]
            if tests::WITHOUT_EMPTY_PATH.get() {
                return Err(Errno::NOENT);
            }
            rustix::fs::linkat(&self.file, c"", &self.directory, &self.name, AtFlags::EMPTY_PATH)
        });
        match linked {
            Err(e) if e.raw_os_error() == Some(Errno::NOENT.raw_os_error()) => {}
            linked => return linked,
        }
        let link = format!("/proc/self/fd/{}", self.file.as_raw_fd());
        let ((), temporary) = NewFile::make_temporary(self.directory.as_fd(), |name| {
            rustix::fs::linkat(CWD, link.as_str(), &self.directory, name, AtFlags::SYMLINK_FOLLOW)
        })?;
        self.temporary = Some(temporary);
        let temporary = self.temporary.as_deref().expect("the name was just set");
        if !self.names_file(temporary)? {
            return Err(io::Error::other("the link of /proc/self/fd leads to another file"));
        }
        self.rename()
    }

    /// Renames the file from its name nobody can guess to its own, without
    /// replacing anything. Where the file system has no RENAME_NOREPLACE,
    /// the file gets a link of its own name instead, and keeps the other
    /// name until [`NewFile::finish`] removes it.
    fn rename(&mut self) -> io::Result<()> {
        let temporary = self
            .temporary
            .clone()
            .expect("only a file with a temporary name is renamed");
        let (directory, name) = (&self.directory, &self.name);
        let renamed = self.give_name(|| {
            #[cfg(test)]
            if tests::WITHOUT_NOREPLACE.get() {
                return Err(Errno::INVAL);
            }
            rustix::fs::renameat_with(directory, &temporary, directory, name, RenameFlags::NOREPLACE)
        });
        match renamed {
            Ok(()) => {
                self.temporary = None;
                Ok(())
            }
            Err(e)
                if matches!(
                    Errno::from_io_error(&e),
                    Some(Errno::INVAL | Errno::NOSYS | Errno::OPNOTSUPP)
                ) =>
            {
                self.give_name(|| rustix::fs::linkat(directory, &temporary, directory, name, AtFlags::empty()))
            }
            Err(e) => Err(e),
        }
    }

    /// Makes `give`, which gives the file its name without replacing
    /// anything, again where it was interrupted. One that was interrupted
    /// can have given the name before it failed, and the same call fails
    /// then: where the name leads to the file by then, the file has it.
    fn give_name(&self, mut give: impl FnMut() -> rustix::io::Result<()>) -> io::Result<()> {
        let mut interrupted = false;
        loop {
            match give() {
                Ok(()) => return Ok(()),
                Err(Errno::INTR) => interrupted = true,
                Err(_) if interrupted && self.names_file(&self.name)? => return Ok(()),
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// Whether the name `name` in the directory leads to the file.
    fn names_file(&self, name: &CStr) -> io::Result<bool> {
        let request = StatxFlags::INO;
        let found = retry_on_intr(|| rustix::fs::statx(&self.directory, name, AtFlags::SYMLINK_NOFOLLOW, request));
        let found = match found {
            Ok(found) => found,
            Err(Errno::NOENT) => return Ok(false),
            Err(e) => return Err(e.into()),
        };
        let flags = AtFlags::EMPTY_PATH.union(AtFlags::SYMLINK_NOFOLLOW);
        let file = retry_on_intr(|| rustix::fs::statx(&self.file, c"", flags, request))?;
        let same = (found.stx_dev_major, found.stx_dev_minor, found.stx_ino);
        Ok(same == (file.stx_dev_major, file.stx_dev_minor, file.stx_ino))
    }
}

impl Drop for NewFile {
    /// Removes the name nobody can guess that the file has, if it has one,
    /// so that nothing is left of a file that never got its own.
    fn drop(&mut self) {
        if let Some(temporary) = self.temporary.take() {
            let _ = remove(self.directory.as_fd(), &temporary);
        }
    }
}

/// Removes the name `name` from the directory `directory`. A removal that
/// was interrupted can have removed it before it failed, so one that finds
/// the name gone is done.
fn remove(directory: BorrowedFd<'_>, name: &CStr) -> io::Result<()> {
    #[cfg(test)]
    if tests::FAILING_REMOVES.get() > 0 {
        tests::FAILING_REMOVES.set(tests::FAILING_REMOVES.get() - 1);
        return Err(Errno::IO.into());
    }
    match retry_on_intr(|| rustix::fs::unlinkat(directory, name, AtFlags::empty())) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::fs;
    use std::io::Write;
    use std::path::PathBuf;

    thread_local! {
        /// Whether O_TMPFILE fails on this thread, as on a file system
        /// without it.
        pub(super) static WITHOUT_TMPFILE: Cell<bool> = const { Cell::new(false) };
        /// Whether a link of a descriptor fails with ENOENT on this thread,
        /// as before Linux 6.10 for a process that may not look up any
        /// name.
        pub(super) static WITHOUT_EMPTY_PATH: Cell<bool> = const { Cell::new(false) };
        /// Whether RENAME_NOREPLACE fails with EINVAL on this thread, as on
        /// a file system without it.
        pub(super) static WITHOUT_NOREPLACE: Cell<bool> = const { Cell::new(false) };
        /// How many of the next removals of a name fail with EIO on this
        /// thread.
        pub(super) static FAILING_REMOVES: Cell<u32> = const { Cell::new(0) };
    }

    /// A directory of its own below the temporary directory, removed with
    /// everything in it when the test ends.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> TempDir {
            let path = std::env::temp_dir().join(format!("fsmanifest-{}-{}", name, std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir(&path).unwrap();
            TempDir(path)
        }

        /// The names in the directory, sorted.
        fn names(&self) -> Vec<String> {
            let mut names: Vec<String> = fs::read_dir(&self.0)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// The ways a file gets its name: with O_TMPFILE and a link of its
    /// descriptor, through the link of procfs where the link of a
    /// descriptor fails, and with a name nobody can guess where there is
    /// no O_TMPFILE, each as whether O_TMPFILE and the link of a descriptor
    /// fail.
    const WAYS: [(bool, bool); 3] = [(false, false), (false, true), (true, false)];

    /// Runs `test` once for each of the ways a file gets its name, each in
    /// a directory of its own named after `name`.
    fn each_way(name: &str, test: impl Fn(&TempDir, bool)) {
        for (way, (without_tmpfile, without_empty_path)) in WAYS.into_iter().enumerate() {
            WITHOUT_TMPFILE.set(without_tmpfile);
            WITHOUT_EMPTY_PATH.set(without_empty_path);
            let tmp = TempDir::new(&format!("{}-{}", name, way));
            test(&tmp, without_tmpfile);
        }
        WITHOUT_TMPFILE.set(false);
        WITHOUT_EMPTY_PATH.set(false);
    }

    /// A new file has no name until it is finished, or one nobody can
    /// guess where there is no O_TMPFILE, and its own name after, with what
    /// was written to it, and no other.
    #[test]
    fn named_once_finished() {
        each_way("new-file-named", |tmp, without_tmpfile| {
            let new = NewFile::create(&tmp.0, Path::new("out")).unwrap();
            new.file().write_all(b"manifest").unwrap();
            let names = tmp.names();
            match without_tmpfile {
                false => assert!(names.is_empty(), "{:?}", names),
                true => assert!(names.len() == 1 && names[0].starts_with(".#uapi16-"), "{:?}", names),
            }
            new.finish().unwrap();
            assert_eq!(tmp.names(), ["out"]);
            assert_eq!(fs::read(tmp.0.join("out")).unwrap(), b"manifest");
        });
    }

    /// A new file that is dropped leaves nothing behind.
    #[test]
    fn nothing_left_when_dropped() {
        each_way("new-file-dropped", |tmp, _| {
            let new = NewFile::create(&tmp.0, Path::new("out")).unwrap();
            new.file().write_all(b"half a manifest").unwrap();
            drop(new);
            assert!(tmp.names().is_empty());
        });
    }

    /// Where the file system has no RENAME_NOREPLACE, the file gets a link
    /// of its own name, and keeps the name nobody can guess, which the
    /// finish removes. Where that fails, the finish fails, and the drop
    /// tries once more, so that the file is left with its own name alone.
    /// The file gets the name nobody can guess where there is no O_TMPFILE,
    /// and through the link of procfs.
    #[test]
    fn removes_the_name_nobody_can_guess_once_more() {
        for (way, (without_tmpfile, without_empty_path)) in [(true, false), (false, true)].into_iter().enumerate() {
            WITHOUT_TMPFILE.set(without_tmpfile);
            WITHOUT_EMPTY_PATH.set(without_empty_path);
            WITHOUT_NOREPLACE.set(true);
            let tmp = TempDir::new(&format!("new-file-removed-{}", way));
            let new = NewFile::create(&tmp.0, Path::new("out")).unwrap();
            new.file().write_all(b"manifest").unwrap();
            FAILING_REMOVES.set(1);
            let e = new.finish().unwrap_err();
            assert_eq!(Errno::from_io_error(&e), Some(Errno::IO), "{}", way);
            assert_eq!(FAILING_REMOVES.get(), 0, "{}", way);
            assert_eq!(tmp.names(), ["out"], "{}", way);
            assert_eq!(fs::read(tmp.0.join("out")).unwrap(), b"manifest", "{}", way);
        }
        WITHOUT_TMPFILE.set(false);
        WITHOUT_EMPTY_PATH.set(false);
        WITHOUT_NOREPLACE.set(false);
    }

    /// A name that something has already fails when the file is made, and
    /// a name that something takes in between fails when the file is to
    /// get it, which leaves what has the name as it is, and nothing else.
    #[test]
    fn never_replaces_anything() {
        each_way("new-file-taken", |tmp, _| {
            fs::write(tmp.0.join("out"), b"theirs").unwrap();
            let e = NewFile::create(&tmp.0, Path::new("out")).err().unwrap();
            assert_eq!(e.kind(), io::ErrorKind::AlreadyExists);
            fs::remove_file(tmp.0.join("out")).unwrap();
            let new = NewFile::create(&tmp.0, Path::new("out")).unwrap();
            new.file().write_all(b"ours").unwrap();
            fs::write(tmp.0.join("out"), b"theirs").unwrap();
            let e = new.finish().unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::AlreadyExists);
            assert_eq!(tmp.names(), ["out"]);
            assert_eq!(fs::read(tmp.0.join("out")).unwrap(), b"theirs");
        });
    }
}
