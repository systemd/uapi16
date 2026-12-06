// SPDX-License-Identifier: LGPL-2.1-or-later
//! [`OnceBox`], a value that is made when it is first asked for, and kept.

use super::*;

/// A value that is made when it is first asked for, and kept: what a
/// OnceLock is, without its lock.
///
/// A lock would be held while the value is made. Another thread can fork at
/// any time, and its child has that one thread: there the lock is never
/// released, and whoever asks for the same value waits for it forever. So
/// no thread waits for another here. Threads that ask at the same time make
/// a value each. The one that is stored first is the value, and the others
/// drop theirs.
#[derive(Debug)]
pub(super) struct OnceBox<T> {
    /// The value, which was a Box, or null as long as there is none.
    value: AtomicPtr<T>,
    /// The cell owns the value, though it holds it as a pointer.
    owned: PhantomData<Box<T>>,
}

impl<T> OnceBox<T> {
    /// A cell without a value.
    pub(super) const fn new() -> OnceBox<T> {
        OnceBox {
            value: AtomicPtr::new(ptr::null_mut()),
            owned: PhantomData,
        }
    }

    /// Forgets the value, so that the next one who asks has it made anew.
    pub(super) fn reset(&mut self) {
        let value = mem::replace(self.value.get_mut(), ptr::null_mut());
        if !value.is_null() {
            // SAFETY: `value` came from Box::into_raw() in get_or_init() and
            // was stored, so the cell owns it. Nothing borrows it any more:
            // every borrow of it is one of the cell, which is borrowed
            // mutably here. A caller that passes it back to a call has it
            // read and copied before, see Text.
            drop(unsafe { Box::from_raw(value) });
        }
    }

    /// The value, to change it, where one was made.
    pub(super) fn get_mut(&mut self) -> Option<&mut T> {
        let value = *self.value.get_mut();
        // SAFETY: a value that is not null came from Box::into_raw() in
        // get_or_init() and was stored, so the cell owns it. Nothing else
        // borrows it: every borrow of it is one of the cell, which is
        // borrowed mutably here. A caller that passes a part of it back to
        // a call has it read and copied before, see Text.
        unsafe { value.as_mut() }
    }
}

// A value can be made by one thread and dropped by another, and several
// threads can read it at once.
impl<T: Send + Sync> OnceBox<T> {
    /// The value, which `make` makes where there is none yet.
    pub(super) fn get_or_init(&self, make: impl FnOnce() -> T) -> &T {
        let mut value = self.value.load(atomic::Ordering::Acquire);
        if value.is_null() {
            let made = Box::into_raw(Box::new(make()));
            let stored = self.value.compare_exchange(
                ptr::null_mut(),
                made,
                atomic::Ordering::AcqRel,
                atomic::Ordering::Acquire,
            );
            value = match stored {
                Ok(_) => made,
                Err(theirs) => {
                    // SAFETY: `made` came from Box::into_raw() just now and
                    // was not stored, so nothing else has it.
                    drop(unsafe { Box::from_raw(made) });
                    theirs
                }
            };
        }
        // SAFETY: `value` came from Box::into_raw() and was stored, so the
        // cell owns it, and it is dropped by reset() and by drop() alone.
        // Both borrow the cell mutably, which they can't while this borrow
        // of it lasts.
        unsafe { &*value }
    }
}

impl<T> Default for OnceBox<T> {
    fn default() -> OnceBox<T> {
        OnceBox::new()
    }
}

impl<T> Drop for OnceBox<T> {
    fn drop(&mut self) {
        self.reset();
    }
}
