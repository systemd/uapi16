// SPDX-License-Identifier: LGPL-2.1-or-later
//! Strings that can hold a secret, which are overwritten with zeroes
//! before their memory goes back to the allocator. The value of an HTTP
//! header field of a contents object is one: it can carry a credential,
//! such as the token of an `Authorization` field.
//!
//! The zeroes are written with volatile writes, which the compiler does not
//! leave out as writes that nothing reads, and a fence after them keeps it
//! from moving them behind the free. Those writes are the unsafe code of
//! the module. What a string held before it was moved to a larger buffer,
//! and the copies others made of it, are out of its reach. Debug shows no
//! more of such a string than that it is one.

use std::fmt;
use std::mem;
use std::ops::Deref;
use std::sync::atomic::{compiler_fence, Ordering};

/// What Debug shows in place of a string that can hold a secret.
const REDACTED: &str = "[redacted]";

/// Overwrites `bytes` with zeroes, in a way the compiler does not leave
/// out.
fn wipe(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        // SAFETY: `byte` is a reference, so it is valid and aligned for the
        // write of a u8.
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// `bytes` with every byte of its buffer overwritten with zeroes, those
/// past its length too, which can hold what it held before it was made
/// shorter. It is as long as its buffer then, which takes no new memory.
fn wiped(mut bytes: Vec<u8>) -> Vec<u8> {
    bytes.resize(bytes.capacity(), 0);
    wipe(&mut bytes);
    bytes
}

/// A string that is overwritten with zeroes when it goes away: when it is
/// dropped, and so when something takes its place. Otherwise it is the
/// string it holds.
#[derive(Clone, Default, PartialEq, Eq)]
#[cfg_attr(test, derive(PartialOrd, Ord))]
pub(crate) struct WipedString(String);

impl WipedString {
    /// The string.
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl Drop for WipedString {
    fn drop(&mut self) {
        // An empty string has no buffer, so the one that takes its place
        // takes no memory.
        drop(wiped(mem::take(&mut self.0).into_bytes()));
    }
}

impl From<String> for WipedString {
    fn from(text: String) -> WipedString {
        WipedString(text)
    }
}

#[cfg(test)]
impl From<&str> for WipedString {
    fn from(text: &str) -> WipedString {
        WipedString(text.to_owned())
    }
}

impl Deref for WipedString {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for WipedString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

/// A string as C takes it, which ends in a NUL, and which is overwritten
/// with zeroes when it is dropped. A string with a NUL of its own is the
/// empty string, which C can take, as with the other strings the C API
/// hands out. That one has no buffer, and neither has the default, which
/// is the empty string as well.
#[cfg(feature = "capi")]
#[derive(Default)]
pub(crate) struct WipedCString(Option<std::ffi::CString>);

#[cfg(feature = "capi")]
impl WipedCString {
    /// A copy of `text`. Its buffer is as long as the string and its NUL
    /// from the start: a buffer that is moved on the way holds nothing but
    /// zeroes then, and the string is moved nowhere after it is in it.
    pub(crate) fn new(text: &str) -> WipedCString {
        // A boxed slice has no room to spare, and neither has the vector
        // made of one.
        let mut bytes = vec![0; text.len() + 1].into_boxed_slice().into_vec();
        bytes[..text.len()].copy_from_slice(text.as_bytes());
        match std::ffi::CString::from_vec_with_nul(bytes) {
            Ok(text) => WipedCString(Some(text)),
            Err(e) => {
                drop(wiped(e.into_bytes()));
                WipedCString::default()
            }
        }
    }

    /// The string, as C takes it.
    pub(crate) fn as_ptr(&self) -> *const std::ffi::c_char {
        self.0.as_deref().unwrap_or(c"").as_ptr()
    }
}

#[cfg(feature = "capi")]
impl fmt::Debug for WipedCString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

#[cfg(feature = "capi")]
impl Drop for WipedCString {
    fn drop(&mut self) {
        if let Some(text) = self.0.take() {
            drop(wiped(text.into_bytes_with_nul()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every byte of the buffer is overwritten, those past the length of
    /// what it holds as well.
    #[test]
    fn wiped_buffers() {
        let mut text = String::with_capacity(64);
        text.push_str("Bearer secret, and some more");
        text.truncate(13);
        let bytes = wiped(text.into_bytes());
        assert_eq!(bytes.len(), 64);
        assert!(bytes.iter().all(|&byte| byte == 0));
        assert!(wiped(Vec::new()).is_empty());
    }

    /// A string that is wiped is the string it holds until then. Debug
    /// shows none of it.
    #[test]
    fn wiped_strings() {
        let text = WipedString::from("Bearer secret");
        assert_eq!(text.as_str(), "Bearer secret");
        assert_eq!(&*text, "Bearer secret");
        assert_eq!(format!("{:?}", text), REDACTED);
        assert_eq!(text.clone(), text);
        assert!(WipedString::from(String::new()) < text);
        drop(text);
        drop(WipedString::default());
    }

    /// The same for one as C takes it. One with a NUL of its own is the
    /// empty string, and so is the default. Either takes no more room than
    /// a CString.
    #[cfg(feature = "capi")]
    #[test]
    fn wiped_c_strings() {
        assert_eq!(size_of::<WipedCString>(), size_of::<std::ffi::CString>());
        let text = WipedCString::new("Bearer secret");
        // SAFETY: the pointer is that of the string, which ends in a NUL
        // and lives for as long as `text`.
        let read = unsafe { std::ffi::CStr::from_ptr(text.as_ptr()) };
        assert_eq!(read, c"Bearer secret");
        assert_eq!(format!("{:?}", text), REDACTED);
        let nul = WipedCString::new("a\0b");
        // SAFETY: as above.
        assert_eq!(unsafe { std::ffi::CStr::from_ptr(nul.as_ptr()) }, c"");
        let empty = WipedCString::new("");
        // SAFETY: as above.
        assert_eq!(unsafe { std::ffi::CStr::from_ptr(empty.as_ptr()) }, c"");
        drop(text);
        drop(nul);
        let none = WipedCString::default();
        // SAFETY: as above.
        assert_eq!(unsafe { std::ffi::CStr::from_ptr(none.as_ptr()) }, c"");
        drop(none);
    }

    /// The copies a contents object keeps of the values of its header
    /// fields are overwritten when it lets them go: when a field of the
    /// same name takes the place of one, when its fields are set again, and
    /// when it is dropped. A field that is added takes its value as it is,
    /// and leaves no copy behind. What the test frees itself it sees, so it
    /// would see an unwiped copy.
    #[cfg(not(miri))]
    #[test]
    fn contents_objects_wipe_their_values() {
        use crate::{ContentsLocation, ContentsObject};
        const SECRET: &[u8] = b"secret-of-a-contents-object";
        let value = || format!("Bearer {}", std::str::from_utf8(SECRET).unwrap());
        let own = value();
        assert_eq!(watched::freed_with(SECRET, || drop(own)), (1, 1));
        let mut contents = ContentsObject::new(ContentsLocation::Url("https://example.com/x".into()));
        let added = value();
        let (_, marked) = watched::freed_with(SECRET, || contents.add_http_header("Authorization".into(), added));
        assert_eq!(marked, 0);
        let replaced = || contents.add_http_header("authorization".into(), "Bearer x".into());
        let (freed, marked) = watched::freed_with(SECRET, replaced);
        assert!(freed > 0 && marked == 0);
        let headers: Vec<(&str, &str)> = contents.http_headers().collect();
        assert_eq!(headers, [("authorization", "Bearer x")]);
        contents
            .set_http_headers(vec![("Authorization".into(), value())])
            .unwrap();
        let (freed, marked) = watched::freed_with(SECRET, || contents.set_http_headers(Vec::new()).unwrap());
        assert!(freed > 0 && marked == 0);
        // A call that is refused wipes the values it was given as well.
        let twice = vec![("Authorization".into(), value()), ("AUTHORIZATION".into(), value())];
        let refused = || drop(contents.set_http_headers(twice).unwrap_err());
        let (freed, marked) = watched::freed_with(SECRET, refused);
        assert!(freed > 0 && marked == 0);
        contents
            .set_http_headers(vec![("Authorization".into(), value())])
            .unwrap();
        let copy = contents.clone();
        let (freed, marked) = watched::freed_with(SECRET, || drop(contents));
        assert!(freed > 0 && marked == 0);
        let (freed, marked) = watched::freed_with(SECRET, || drop(copy));
        assert!(freed > 0 && marked == 0);
    }
}

/// The allocator of the tests, which looks at what a thread frees: while
/// the thread watches for a marker, it counts the blocks the thread frees,
/// and those that still hold the marker. Otherwise it is the allocator of
/// the system. Miri has an allocator of its own, and none of this.
#[cfg(all(test, not(miri)))]
mod watched {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;

    thread_local! {
        /// The marker the thread watches for, while it does.
        static MARKER: Cell<Option<&'static [u8]>> = const { Cell::new(None) };
        /// How many blocks the thread freed while it watched, and how many
        /// of them held the marker.
        static FREED: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
    }

    /// The allocator of the system, which looks at what is freed.
    struct Watching;

    #[global_allocator]
    static WATCHING: Watching = Watching;

    // SAFETY: every call goes to the allocator of the system with what it
    // was given, which the caller vouches for as it does for this one. A
    // reallocation is an allocation, a copy and a free of this allocator,
    // so the old block is looked at as well.
    unsafe impl GlobalAlloc for Watching {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            // SAFETY: as the caller promises for this call.
            unsafe { System.alloc(layout) }
        }

        unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
            // A thread that is being torn down watches for nothing.
            if let Ok(Some(marker)) = MARKER.try_with(Cell::get) {
                // SAFETY: the block is valid for the read of its size until
                // it is freed below, and memmem() reads it as C reads
                // memory, whatever Rust knows of its bytes.
                let found = unsafe { libc::memmem(block.cast(), layout.size(), marker.as_ptr().cast(), marker.len()) };
                let _ = FREED.try_with(|freed| {
                    let (blocks, marked) = freed.get();
                    freed.set((blocks + 1, marked + usize::from(!found.is_null())));
                });
            }
            // SAFETY: as the caller promises for this call.
            unsafe { System.dealloc(block, layout) }
        }
    }

    /// Runs `call`, and returns how many blocks it freed, and how many of
    /// them held `marker`.
    pub(super) fn freed_with(marker: &'static [u8], call: impl FnOnce()) -> (usize, usize) {
        FREED.with(|freed| freed.set((0, 0)));
        MARKER.with(|watched| watched.set(Some(marker)));
        call();
        MARKER.with(|watched| watched.set(None));
        FREED.with(Cell::get)
    }
}
