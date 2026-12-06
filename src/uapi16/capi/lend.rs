// SPDX-License-Identifier: LGPL-2.1-or-later
//! The descriptors of callers, and what the library makes of one that a
//! caller lends it. Fields are private to a module and not to a type, so
//! these have a module of their own, and the rest of the module capi can't
//! reach into a [`Descriptor`] or a [`Lent`]. It makes a descriptor only
//! with the unsafe [`Descriptor::new`], but for its tests, which make one
//! of a `BorrowedFd`. It lends one only with the unsafe
//! [`Descriptor::lend`], and gets what a `Lent` holds as a shared
//! reference only, through which nothing can take it out and drop it,
//! which would close the descriptor.
//!
//! The bytes a caller lends to a reader are a [`LentBytes`], which only its
//! unsafe [`LentBytes::new`] makes.

use std::ffi::c_int;
use std::fs::File;
use std::io::{self, Read, Write};
use std::marker::PhantomData;
use std::mem::{self, ManuallyDrop};
use std::ops::Deref;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, OwnedFd};
use std::slice;
use std::sync::Arc;

use super::uapi16_error;

/// A descriptor as a caller passes it: a number, which is one of its
/// open descriptors unless it is negative.
#[derive(Clone, Copy, Debug)]
pub(super) struct Descriptor<'fd>(c_int, PhantomData<BorrowedFd<'fd>>);

impl<'fd> Descriptor<'fd> {
    /// The descriptor `fd` of a caller.
    ///
    /// # Safety
    ///
    /// Unless `fd` is negative, it is an open descriptor, and stays open
    /// for `'fd`.
    pub(super) unsafe fn new(fd: c_int) -> Descriptor<'fd> {
        Descriptor(fd, PhantomData)
    }

    /// Borrows the descriptor. A negative number is none, also
    /// AT_FDCWD, which stands for a directory only where a path is
    /// looked up.
    pub(super) fn borrow(self) -> Result<BorrowedFd<'fd>, uapi16_error> {
        if self.0 < 0 {
            return Err(uapi16_error::invalid_argument(
                uapi16_error::NO_DESCRIPTOR,
                c"a descriptor is negative, which is no descriptor",
            ));
        }
        // SAFETY: the number is not negative, so it is not -1, and
        // whoever made this said that it is an open descriptor then,
        // which stays open for `'fd`.
        Ok(unsafe { BorrowedFd::borrow_raw(self.0) })
    }

    /// Lends the descriptor to a `T` made of it, which holds it as if
    /// it owned it. Nothing closes the descriptor all the same, and no
    /// duplicate is made of it: the [`Lent`] this returns gives it back
    /// when it is dropped.
    ///
    /// # Safety
    ///
    /// The descriptor stays open until the `Lent` this returns is
    /// dropped.
    pub(super) unsafe fn lend<T: Borrower>(self) -> Result<Lent<T>, uapi16_error> {
        let fd = self.borrow()?;
        // SAFETY: the descriptor is open, and stays open for as long as
        // the `Lent` lives, as the caller says. It is owned in name
        // only: `T` keeps it, as its impl of Borrower vouches, and
        // `Lent` takes it out of `T` again instead of closing it.
        let owned = unsafe { OwnedFd::from_raw_fd(fd.as_raw_fd()) };
        Ok(Lent(ManuallyDrop::new(T::from(owned))))
    }
}

/// The descriptor `fd`, which is open for `'fd`.
#[cfg(test)]
impl<'fd> From<BorrowedFd<'fd>> for Descriptor<'fd> {
    fn from(fd: BorrowedFd<'fd>) -> Descriptor<'fd> {
        Descriptor(fd.as_raw_fd(), PhantomData)
    }
}

/// What the library makes of a descriptor that a caller lends it, and
/// that can be taken apart for the descriptor again.
///
/// # Safety
///
/// from() keeps the descriptor it is given and makes no duplicate of
/// it. into_descriptor() returns that same descriptor, or None while
/// something still shares it, and nothing ever closes it.
pub(super) unsafe trait Borrower: From<OwnedFd> {
    /// The descriptor this was made of. None where something shares it
    /// still: nothing closes it then either.
    fn into_descriptor(self) -> Option<OwnedFd>;
}

/// The file a manifest is read from or written to.
// SAFETY: from() makes a file of the descriptor itself, not of a
// duplicate, and into() hands that same descriptor back. A file closes
// its descriptor only where it is dropped, and into_descriptor() takes
// it apart instead.
unsafe impl Borrower for File {
    fn into_descriptor(self) -> Option<OwnedFd> {
        Some(self.into())
    }
}

/// The directory of a new manifest file, which the file shares with
/// what else the writer keeps there while the manifest is built.
// SAFETY: from() moves the descriptor into a new Arc, and try_unwrap()
// hands that same one back where nothing else shares the Arc. Where
// something does, this Arc is forgotten. Its count then never gets to
// 0, so nothing drops the descriptor, which would close it.
unsafe impl Borrower for Arc<OwnedFd> {
    /// A directory that something shares still is forgotten and not
    /// dropped, so that whatever drops it last does not close it.
    fn into_descriptor(self) -> Option<OwnedFd> {
        Arc::try_unwrap(self).map_err(mem::forget).ok()
    }
}

/// What the library holds of a descriptor that a caller lends it: `T`
/// is made of the descriptor as if it owned it. The descriptor stays
/// the caller's, which keeps it open for as long as this lives. When
/// this is dropped, `T` is taken apart and the descriptor is left open:
/// nothing here closes it, and no duplicate is made of it. Until then
/// `T` stays in here, since nothing but a shared reference to it comes
/// out.
#[derive(Debug)]
pub(super) struct Lent<T: Borrower>(ManuallyDrop<T>);

impl<T: Borrower> Deref for Lent<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: Borrower> Drop for Lent<T> {
    fn drop(&mut self) {
        // SAFETY: the value is taken out once, here, and nothing uses
        // this after it was dropped.
        let made = unsafe { ManuallyDrop::take(&mut self.0) };
        if let Some(descriptor) = made.into_descriptor() {
            // The descriptor is the caller's, which closes it.
            let _ = descriptor.into_raw_fd();
        }
    }
}

/// Reads through a `&File`, which reads as a `File` does.
impl Read for Lent<File> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (&**self).read(buf)
    }
}

/// Writes through a `&File`, which writes as a `File` does.
impl Write for Lent<File> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        (&**self).write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        (&**self).flush()
    }
}

/// The bytes that a caller lent to uapi16_reader_open_memory(): where they
/// are, how many there are, and how many of them were read. They stay
/// where they are and as they are until the reader is freed, which drops
/// this. No reference to them is kept but for each read.
#[derive(Debug)]
pub(super) struct LentBytes {
    at: *const u8,
    size: usize,
    read: usize,
}

// SAFETY: the bytes stay as they are while this has them, as whoever made
// it said, so any thread can read them. A reader, which has this, is used
// by one thread at a time.
unsafe impl Send for LentBytes {}

impl LentBytes {
    /// The bytes `bytes` of a caller, to read until this is dropped.
    ///
    /// # Safety
    ///
    /// The bytes stay where they are and as they are until this is
    /// dropped, not only for the lifetime of `bytes`.
    pub(super) unsafe fn new(bytes: &[u8]) -> LentBytes {
        LentBytes {
            at: bytes.as_ptr(),
            size: bytes.len(),
            read: 0,
        }
    }

    /// Where the bytes are and how many there are.
    #[cfg(test)]
    pub(super) fn lent(&self) -> (*const u8, usize) {
        (self.at, self.size)
    }
}

impl Read for LentBytes {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // SAFETY: the pointer and the size are those of a slice, whose
        // bytes stay where they are and as they are until this is dropped,
        // as whoever made this said.
        let bytes = unsafe { slice::from_raw_parts(self.at, self.size) };
        let rest = bytes.get(self.read..).unwrap_or_default();
        let count = rest.len().min(buf.len());
        buf[..count].copy_from_slice(&rest[..count]);
        self.read += count;
        Ok(count)
    }
}
