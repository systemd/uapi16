// SPDX-License-Identifier: LGPL-2.1-or-later
//! The process an object of the C API was made in, and how a process finds
//! out that it is the child of a fork().

use super::*;

/// The process an object of the C API was made in. After fork() the child
/// has the objects of its parent, and must not use them: they share with
/// the parent descriptors, scratch files and a manifest file that is still
/// being written. A call on such an object fails with ECHILD.
///
/// A process is known by its generation, see [`ForkCheck`]: a number that
/// the child of a fork() does not have in common with its parent. An object
/// has the generation of the process that made it.
///
/// A call is checked in the order sd-bus checks one: what it is given
/// first, an object, a string, a flag, a name or a descriptor, which fails
/// with EINVAL or EBADF, then the process, and then what the options and
/// the writer say of themselves: the features of the options where a
/// writer is made, and whether the writer takes anything more. Nothing is
/// done before the process is checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Process {
    /// A process with its generation.
    Known(NonZeroUsize),
    /// A process without a generation, since its line of processes used up
    /// every one of them. No object is an object of such a process, also
    /// none it makes itself.
    Spent,
    /// A process that nothing tells from its children: the kernel gave it
    /// no page that is wiped in a child, see [`ForkCheck::current`].
    /// Nothing is checked there. A child uses the objects of its parent
    /// like its own, and frees them like its parent would.
    Untold,
}

impl Process {
    /// The process that is running.
    pub(super) fn current() -> Process {
        match ForkCheck::current() {
            Some(check) => check.generation().map_or(Process::Spent, Process::Known),
            None => Process::Untold,
        }
    }

    /// Fails in any process but this one.
    pub(super) fn check(self) -> Result<(), uapi16_error> {
        if self.is(Process::current()) {
            Ok(())
        } else {
            Err(uapi16_error::invalid_argument(
                libc::ECHILD,
                c"the object is one of another process: the child of a fork() can't use an object of its parent",
            ))
        }
    }

    /// Whether this is the process `running`, as far as that can be told.
    /// A process without a generation is no process that is known, not even
    /// itself. Where nothing tells a child, every process passes for the
    /// one that is running. So does the process of an object that was made
    /// without a page, also in a process that has one by now.
    pub(super) fn is(self, running: Process) -> bool {
        match (self, running) {
            (Process::Known(made), Process::Known(now)) => made == now,
            (Process::Spent, _) | (_, Process::Spent) => false,
            (Process::Untold, _) | (_, Process::Untold) => true,
        }
    }
}

/// How a process finds out that it is the child of a fork(), which has the
/// objects of its parent in its memory: by a page of memory that a child
/// gets filled with zeroes, one with MADV_WIPEONFORK, see madvise(2). The
/// page holds the generation of the process, which is never 0. A child
/// finds 0 there and takes the next generation. So a child is known also
/// where it has the PID of its parent, as the first process of a new PID
/// namespace can have, and no call asks the kernel for a PID.
#[derive(Clone, Copy, Debug)]
pub(super) struct ForkCheck(&'static AtomicUsize);

impl ForkCheck {
    /// How many bytes are mapped for the generation. The kernel maps whole
    /// pages, so this is one page.
    const LEN: usize = size_of::<AtomicUsize>();

    /// The first generation. 0 is what a page holds that has none.
    const FIRST: usize = 1;

    /// The page of this process, by which it and its children are told
    /// apart. None where the kernel makes no such page: an old one, or one
    /// that a seccomp filter keeps a process from. Nothing tells a child
    /// there, and there is nothing to fall back to: the calls go on, in a
    /// child as in its parent. The first call of a process finds that out,
    /// and a child has what its parent found.
    ///
    /// No lock is held for that. Another thread can fork at any time, and
    /// its child has that one thread: a lock that another thread of the
    /// parent held is never released there, and the first call of the child
    /// would wait for it forever. So threads that make the first call at
    /// the same time map a page each. The page that is stored first is the
    /// page of the process, and the other threads unmap theirs. A child that
    /// is forked before a page is stored maps its own.
    fn current() -> Option<ForkCheck> {
        /// The page of this process, or null as long as it has none.
        static FOUND: AtomicPtr<AtomicUsize> = AtomicPtr::new(ptr::null_mut());
        /// Whether the kernel refused the page, so that it is asked once
        /// and not at every call.
        ///
        /// A refusal need not last. A mmap() can fail once, in a thread
        /// whose first call comes while another thread stores a page. The
        /// process has its page then, and that one call goes on without
        /// it: an object it makes is of no process that is told, and passes
        /// in every child, see [`Process::is`]. Nothing is done about
        /// that. It is what every object is like where the kernel has no
        /// such page, and there the calls are to go on.
        static REFUSED: AtomicBool = AtomicBool::new(false);
        let mut found = FOUND.load(atomic::Ordering::Acquire);
        if found.is_null() {
            if REFUSED.load(atomic::Ordering::Relaxed) {
                return None;
            }
            let Some(mine) = ForkCheck::wiped_page() else {
                REFUSED.store(true, atomic::Ordering::Relaxed);
                return None;
            };
            let stored = FOUND.compare_exchange(
                ptr::null_mut(),
                mine.as_ptr(),
                atomic::Ordering::AcqRel,
                atomic::Ordering::Acquire,
            );
            found = match stored {
                Ok(_) => mine.as_ptr(),
                Err(theirs) => {
                    // SAFETY: `mine` is a mapping of wiped_page() that was
                    // not stored, so nothing refers to the mapping that
                    // goes.
                    unsafe { libc::munmap(mine.as_ptr().cast(), ForkCheck::LEN) };
                    theirs
                }
            };
        }
        // SAFETY: `found` is a mapping of wiped_page() that was stored as
        // the page of the process, and such a mapping is never unmapped. It
        // is as large as an AtomicUsize at least and starts at a page, so
        // it is aligned for one. It is readable and writable, and it was
        // made of zeroes, which are a value of it. Nothing reads or writes
        // it but through references like this one, and the kernel, which
        // fills it with zeroes for a child: the child starts with that, and
        // an atomic is read anew each time.
        Some(ForkCheck(unsafe { &*found }))
    }

    /// Maps a page that a child of a fork() gets filled with zeroes. None
    /// where the kernel refuses the mapping or does not wipe it.
    fn wiped_page() -> Option<NonNull<AtomicUsize>> {
        // Miri has no such madvise(), and stops at it. So there is no
        // page under Miri, as on a kernel that refuses one.
        if cfg!(miri) {
            return None;
        }
        let protection = libc::PROT_READ | libc::PROT_WRITE;
        let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
        // SAFETY: a new mapping of memory that belongs to no file, at an
        // address the kernel picks, changes nothing that is mapped.
        let page = unsafe { libc::mmap(ptr::null_mut(), ForkCheck::LEN, protection, flags, -1, 0) };
        if page == libc::MAP_FAILED {
            return None;
        }
        // SAFETY: `page` is the mapping that was just made, and nothing
        // else has it.
        if unsafe { libc::madvise(page, ForkCheck::LEN, libc::MADV_WIPEONFORK) } != 0 {
            // SAFETY: as above, so nothing refers to the mapping that goes.
            unsafe { libc::munmap(page, ForkCheck::LEN) };
            return None;
        }
        NonNull::new(page.cast())
    }

    /// The generation of the process that is running. None for a process
    /// whose line of processes used up every generation.
    pub(super) fn generation(self) -> Option<NonZeroUsize> {
        /// The generation that is handed out next. A child has the count of
        /// its parent.
        static NEXT: AtomicUsize = AtomicUsize::new(ForkCheck::FIRST);
        ForkCheck::generation_of(self.0, &NEXT)
    }

    /// The generation `page` holds. A page that holds 0 is one that no
    /// generation was stored in yet: that of a process that was just
    /// forked, or one that was just mapped. It gets the generation `next`
    /// counts, which is above every one that was handed out before. Threads
    /// that find 0 at the same time agree on the generation of the one that
    /// stores it first.
    ///
    /// The count stops at its end and does not start over, since a
    /// generation that comes again would be that of an object of a process
    /// long before. A page gets none then, and neither does a page of any
    /// child after it.
    pub(super) fn generation_of(page: &AtomicUsize, next: &AtomicUsize) -> Option<NonZeroUsize> {
        let held = match page.load(atomic::Ordering::Acquire) {
            0 => {
                let taken = ForkCheck::counted(next)?;
                let stored = page.compare_exchange(0, taken, atomic::Ordering::AcqRel, atomic::Ordering::Acquire);
                stored.map_or_else(|theirs| theirs, |_| taken)
            }
            held => held,
        };
        NonZeroUsize::new(held)
    }

    /// Takes the generation `next` is at, and counts one up. None once the
    /// count is at its end, where it stays.
    fn counted(next: &AtomicUsize) -> Option<usize> {
        let mut taken = next.load(atomic::Ordering::Relaxed);
        loop {
            let after = taken.checked_add(1)?;
            match next.compare_exchange_weak(taken, after, atomic::Ordering::Relaxed, atomic::Ordering::Relaxed) {
                Ok(_) => return Some(taken),
                Err(now) => taken = now,
            }
        }
    }

    /// The check of `page`, a page of a test's own, which nothing wipes but
    /// the test.
    #[cfg(test)]
    pub(super) fn with_page(page: &'static AtomicUsize) -> ForkCheck {
        ForkCheck(page)
    }
}
