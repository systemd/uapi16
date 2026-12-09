// SPDX-License-Identifier: LGPL-2.1-or-later
//! The pointers of callers, as the C API takes them: strings, bytes,
//! lists, where calls store what they return, callbacks and objects, see
//! the module capi. Fields are private to a module and not to a type, so
//! these have a module of their own, and the rest of the module capi
//! can't reach into them. It makes one of a pointer only with an unsafe
//! function of its type, which says what the pointer has to be, but for
//! the tests of [`SourceOut`], which make one of a slice.

use super::*;

/// The callback of a caller that takes the signed part of a manifest, as
/// the tee of a reader or a writer of the crate, with the pointer the
/// caller passed with it. Without a callback it takes everything.
///
/// It is declared "C-unwind": a callback that unwinds, such as one that a
/// C++ exception leaves, which the caller rules out, unwinds the frames of
/// the crate, and the process aborts where the unwinding meets the extern
/// "C" function of the library that the caller called, instead of anything
/// undefined happening.
#[derive(Debug)]
pub(super) struct SignedPartFn {
    callback: uapi16_signed_part_fn_t,
    userdata: *mut c_void,
}

// SAFETY: the callback runs on the thread that uses the object that has it,
// which is one thread at a time. That thread may call it with the pointer,
// as the caller arranges where it passes the object to another one.
unsafe impl Send for SignedPartFn {}

impl SignedPartFn {
    /// The callback `callback` of a caller with its `userdata`, or none
    /// where `callback` is NULL.
    ///
    /// # Safety
    ///
    /// Unless `callback` is NULL, it takes a piece and `userdata` as
    /// uapi16_signed_part_fn_t says, returns as a function does, and while
    /// it runs uses neither the object this goes to nor anything that
    /// object owns, nor what the call that runs it holds, as the notes of
    /// uapi16_verifier_ops_t say. `userdata` is what it takes for as long as
    /// it is called, which a reader or a writer that ended no longer does.
    pub(super) unsafe fn new(callback: uapi16_signed_part_fn_t, userdata: *mut c_void) -> SignedPartFn {
        SignedPartFn { callback, userdata }
    }

    /// No callback: every piece is taken, and goes nowhere.
    pub(super) fn none() -> SignedPartFn {
        SignedPartFn {
            callback: None,
            userdata: ptr::null_mut(),
        }
    }

    /// Whether there is no callback, which a caller gave as NULL.
    pub(super) fn is_none(&self) -> bool {
        self.callback.is_none()
    }

    /// What the callback returned, `returned`, a negative number, as the
    /// error of the piece it failed to take. -EAGAIN, -EWOULDBLOCK and
    /// -EINTR say to a caller of the library that nothing was lost and the
    /// call can come again, which it can't: what the callback missed is
    /// gone. They become EIO, and so does a number that is no errno. That
    /// happens before the error is an io::Error, so write_all() never takes
    /// it for an interrupted write and hands the piece over again.
    fn failure(returned: c_int) -> io::Error {
        if returned < -MAX_ERRNO || [-libc::EAGAIN, -libc::EWOULDBLOCK, -libc::EINTR].contains(&returned) {
            io::Error::other(format!("the callback returned {}, which is taken as EIO", returned))
        } else {
            io::Error::from_raw_os_error(-returned)
        }
    }
}

/// The largest errno, as the kernel has it.
const MAX_ERRNO: c_int = 4095;

impl Write for SignedPartFn {
    fn write(&mut self, piece: &[u8]) -> io::Result<usize> {
        let Some(callback) = self.callback else {
            return Ok(piece.len());
        };
        // SAFETY: the callback takes the bytes of a piece for the call and
        // the pointer it was passed with, returns, and uses nothing the
        // library holds now, as whoever made this said.
        let returned = unsafe { callback(piece.as_ptr().cast(), piece.len(), self.userdata) };
        if returned < 0 {
            return Err(SignedPartFn::failure(returned));
        }
        Ok(piece.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The callbacks of a reader of the C API that take the signed part of its
/// manifest, as the tee of its reader of the crate: that of
/// uapi16_reader_set_signed_part_fn() and that of its verifier, in that
/// order, each with every piece. One that fails fails the piece, which the
/// other one does not get where it did not have it yet.
#[derive(Debug)]
pub(super) struct SignedPartFns {
    pub(super) own: SignedPartFn,
    pub(super) verifier: SignedPartFn,
}

impl Write for SignedPartFns {
    fn write(&mut self, piece: &[u8]) -> io::Result<usize> {
        self.own.write_all(piece)?;
        self.verifier.write_all(piece)?;
        Ok(piece.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The callback of a caller that judges a signature object, the verify of
/// a uapi16_verifier_ops_t, with the pointer the caller passed with it. It
/// is declared "C-unwind", as [`SignedPartFn`] is.
#[derive(Debug)]
pub(super) struct VerifyFn {
    callback: uapi16_verify_fn_t,
    userdata: *mut c_void,
}

// SAFETY: as for SignedPartFn, the callback runs on the thread that uses the
// object that has it, which is one thread at a time, and that thread may
// call it with the pointer, as the caller arranges where it passes the
// object to another one.
unsafe impl Send for VerifyFn {}

impl VerifyFn {
    /// None, for no callback.
    pub(super) fn none() -> VerifyFn {
        VerifyFn {
            callback: None,
            userdata: ptr::null_mut(),
        }
    }

    /// What ops->verify of a writer says of the signature object `object`
    /// of the caller: its verdict, or the error of a callback that failed or
    /// gave a number that is no verdict. The verify of a writer is never
    /// NULL, and one that is would be an error as well.
    pub(super) fn verdict_of(&self, object: &uapi16_signature_object) -> Result<Verdict, Error> {
        self.judge(object)?.ok_or_else(|| {
            let message = "the verifier of the writer has no verify";
            Error::new(ErrorKind::Callback, message.to_string())
        })
    }

    /// The callback `callback` of a caller with its `userdata`, which may
    /// be NULL, for none.
    ///
    /// # Safety
    ///
    /// Unless `callback` is NULL, it judges a signature object with
    /// `userdata` and stores its verdict as uapi16_verify_fn_t says, returns
    /// as a function does, and while it runs uses neither the object this
    /// goes to nor anything that object owns, nor what the call that runs
    /// it holds, but for reading the signature object it is given, as the
    /// notes of uapi16_verifier_ops_t say. `userdata` is what it takes for as
    /// long as it is called, which a reader that ended no longer does.
    pub(super) unsafe fn new(callback: uapi16_verify_fn_t, userdata: *mut c_void) -> VerifyFn {
        VerifyFn { callback, userdata }
    }

    /// Whether there is no callback, which a caller gave as NULL.
    pub(super) fn is_none(&self) -> bool {
        self.callback.is_none()
    }

    /// The verdict of the callback on `signature`, where there is one. Its
    /// error, of the kind Callback, has the errno the callback returned, EIO
    /// for one that says that nothing was lost and for a number that is no
    /// errno, as [`SignedPartFn`] has it, and EOPNOTSUPP for a verdict that
    /// this library doesn't have, which a later one may.
    pub(super) fn judge(&self, signature: &uapi16_signature_object) -> Result<Option<Verdict>, Error> {
        let Some(callback) = self.callback else {
            return Ok(None);
        };
        let mut verdict = uapi16_verdict_t::UAPI16_VERDICT_BAD as VerdictNumber;
        // SAFETY: the callback reads the signature object during the call,
        // which is there and which nothing changes meanwhile, stores a
        // verdict in the local, returns, and uses nothing else the library
        // holds now, as whoever made this said.
        let returned = unsafe { callback(signature, self.userdata, &mut verdict) };
        if returned < 0 {
            return Err(Error::verifier(SignedPartFn::failure(returned)));
        }
        match uapi16_verdict_t::rust_of(verdict) {
            Some(verdict) => Ok(Some(verdict)),
            None => {
                let message = format!(
                    "judging a signature object failed: the verifier gave the verdict {:#x}, which this library doesn't have",
                    verdict
                );
                let cause = io::Error::from_raw_os_error(libc::EOPNOTSUPP);
                Err(Error::new(ErrorKind::Callback, message).caused_by(cause))
            }
        }
    }
}

/// A string as a caller passes it: NULL, or NUL-terminated.
///
/// It stays the caller's pointer until a call reads it. A caller can pass a
/// string of the object that the call changes, such as the name of a file
/// object to uapi16_file_object_set_name() of that object, and the change
/// frees it. So the function of a call copies it with one of the safe
/// readers before it borrows the object to change it, and what makes the
/// change takes the copy. A reader takes the string by value, and a Text
/// is no Copy, so the string is read once. The unsafe readers hand out the
/// string itself, for a call that can't afford a copy or that changes
/// nothing, and no reference to it may be left once the call changes
/// something that could free it, not even one in an argument or in a
/// closure.
#[derive(Debug)]
pub(super) struct Text<'a>(*const c_char, PhantomData<&'a CStr>);

impl<'a> Text<'a> {
    /// The string `text` of a caller.
    ///
    /// # Safety
    ///
    /// `text` is NULL, or points to bytes that end in a NUL and that are
    /// valid and do not change for `'a`, but for the call itself, which can
    /// free them once it read them.
    pub(super) unsafe fn new(text: *const c_char) -> Text<'a> {
        Text(text, PhantomData)
    }

    /// A copy of the string, or None for NULL.
    pub(super) fn read(self) -> Option<CString> {
        // SAFETY: the copy is made here, and the reference is gone when this
        // returns.
        unsafe { self.borrow() }.map(CStr::to_owned)
    }

    /// A copy of the string, which has to be one.
    pub(super) fn get(self) -> Result<CString, uapi16_error> {
        self.read().ok_or_else(uapi16_error::misuse)
    }

    /// A copy of the string, which has to be one, once `check` took its
    /// length in bytes. The length is read where the string is, so a string
    /// that `check` refuses leaves no copy behind.
    pub(super) fn get_checked(self, check: fn(usize) -> Result<(), uapi16_error>) -> Result<CString, uapi16_error> {
        // SAFETY: the copy is made here, and the reference is gone when this
        // returns. `check` is a function and holds nothing that could free
        // the string.
        let text = unsafe { self.borrow() }.ok_or_else(uapi16_error::misuse)?;
        check(text.to_bytes().len())?;
        Ok(text.to_owned())
    }

    /// A copy of the string, which has to be one, and UTF-8, that is
    /// overwritten with zeroes when it goes, as one that can carry a
    /// credential, also where the call fails. The bytes are checked where
    /// they are, so a string that is no UTF-8 leaves no copy behind, and
    /// the one copy is made right into what is overwritten.
    pub(super) fn wiped(self) -> Result<WipedString, uapi16_error> {
        // SAFETY: the copy is made here, and the reference is gone when this
        // returns.
        let text = unsafe { self.borrow() }.ok_or_else(uapi16_error::misuse)?;
        let text = text.to_str().map_err(|_| uapi16_error::misuse())?;
        Ok(WipedString::from(text.to_owned()))
    }

    /// The string, where NULL is none.
    pub(super) fn optional(self) -> Option<Text<'a>> {
        (!self.0.is_null()).then_some(self)
    }

    /// The string itself, or None for NULL.
    ///
    /// # Safety
    ///
    /// Nothing frees or changes the string while the reference lives: the
    /// call drops it before it changes anything that could hold the
    /// string, such as the object it was handed out by.
    pub(super) unsafe fn borrow(self) -> Option<&'a CStr> {
        // SAFETY: the pointer is NULL, or points to bytes that end in a NUL
        // and stay as they are for `'a`, as whoever made the string said,
        // and nothing frees them while the reference lives, as the caller
        // says.
        (!self.0.is_null()).then(|| unsafe { CStr::from_ptr(self.0) })
    }

    /// The string as text, whatever it is: NULL is the empty string, and
    /// bytes that are not UTF-8 become the replacement character.
    ///
    /// # Safety
    ///
    /// As for [`Text::borrow`].
    pub(super) unsafe fn lossy(self) -> Cow<'a, str> {
        // SAFETY: as the caller says.
        unsafe { self.borrow() }.map_or(Cow::Borrowed(""), CStr::to_string_lossy)
    }
}

/// Where a call stores its error, as a caller passes it in `reterr_error`:
/// NULL for a caller that wants no error, or a pointer that the call stores
/// one in, which a caller is told to set to NULL.
#[derive(Debug)]
pub(super) struct ErrorOut<'a>(Option<&'a mut *mut uapi16_error>);

impl<'a> ErrorOut<'a> {
    /// Nowhere: what a function has that takes no `reterr_error`.
    pub(super) const NONE: ErrorOut<'static> = ErrorOut(None);

    /// The `reterr_error` of a caller.
    ///
    /// # Safety
    ///
    /// `reterr_error` is NULL, or aligned and valid for the read and the
    /// write of a pointer for `'a`, and nothing else uses what it points to
    /// for `'a`.
    pub(super) unsafe fn new(reterr_error: *mut *mut uapi16_error) -> ErrorOut<'a> {
        // SAFETY: `reterr_error` is NULL or points to a pointer that can be
        // read and written for `'a` and that nothing else uses then, as the
        // caller says.
        ErrorOut(unsafe { reterr_error.as_mut() })
    }

    /// Whether a call can store an error here: the caller passed NULL, or a
    /// pointer that holds NULL. One that holds anything else is not clear,
    /// and a call that is given one is no valid call. What it holds may be an
    /// error that was not freed, which a new one would leak, or no error at
    /// all, so nothing ever reads through it, frees it or replaces it.
    pub(super) fn is_clear(&self) -> bool {
        self.0.as_deref().is_none_or(|held| held.is_null())
    }

    /// What a call returns that ended as `result`: 0, or the errno of the
    /// error, negated. The call stores the error where the caller asked for
    /// one, and writes nothing there where it did not fail. A pointer that
    /// is not clear keeps what it holds: the call was refused for it.
    pub(super) fn returned(self, result: Result<(), uapi16_error>) -> c_int {
        let Err(error) = result else {
            return 0;
        };
        let errno = error.errno;
        if let Some(out) = self.0.filter(|out| out.is_null()) {
            *out = error.into_raw();
        }
        -errno
    }

    /// What a call returns that was to read an object and ended as `read`:
    /// the number of what it read, -EAGAIN without an error where the input
    /// has nothing right now, or what [`ErrorOut::returned`] returns for
    /// the error.
    pub(super) fn read(self, read: Result<uapi16_read_t, Unread>) -> c_int {
        match read {
            // The numbers of uapi16_read_t are small.
            Ok(read) => read as c_int,
            Err(Unread::Again) => -libc::EAGAIN,
            Err(Unread::Failed(e)) => self.returned(Err(e)),
        }
    }
}

/// An object of the C API. A caller holds it by a pointer, and frees it
/// with the function of its type.
pub(super) trait Object: Sized {
    /// Hands the object to a caller.
    fn into_raw(self) -> *mut Self {
        Box::into_raw(Box::new(self))
    }

    /// Frees the object `object` points to, unless that is NULL, and
    /// returns NULL.
    ///
    /// # Safety
    ///
    /// `object` is NULL, or came from [`Object::into_raw`], was not freed
    /// since, and is used by nothing else now or later.
    unsafe fn free(object: *mut Self) -> *mut Self {
        if !object.is_null() {
            // SAFETY: `object` is not NULL, so it came from Box::into_raw()
            // and nothing else has it, as the caller says.
            drop(unsafe { Box::from_raw(object) });
        }
        ptr::null_mut()
    }

    /// What a call returns that was to make an object of this type and
    /// ended as `made`: 0 with the object in `ret_object`, or what
    /// [`ErrorOut::returned`] returns for the error, which goes to
    /// `reterr_error`. A caller that passes NULL for `ret_object` does not
    /// want the object, which is dropped.
    ///
    /// # Safety
    ///
    /// `ret_object` is NULL or valid for the write of a pointer.
    unsafe fn returned(
        made: Result<Self, uapi16_error>,
        ret_object: *mut *mut Self,
        reterr_error: ErrorOut<'_>,
    ) -> c_int {
        let stored = made.map(|object| {
            if !ret_object.is_null() {
                // SAFETY: `ret_object` is not NULL, so it is valid for the
                // write of a pointer, as the caller says.
                unsafe { ret_object.write(object.into_raw()) };
            }
        });
        reterr_error.returned(stored)
    }

    /// What a setter returns that changes the object `object` points to with
    /// `set`: 0, or a negative errno. NULL is no object.
    ///
    /// # Safety
    ///
    /// `object` is NULL, or an object of a caller that nothing else uses
    /// during the call.
    unsafe fn change(object: *mut Self, set: impl FnOnce(&mut Self) -> Result<(), uapi16_error>) -> c_int {
        // SAFETY: `object` is NULL or an object nothing else uses now, as the
        // caller says.
        let object = unsafe { object.as_mut() };
        ErrorOut::NONE.returned(object.ok_or_else(uapi16_error::misuse).and_then(set))
    }

    /// What a getter returns that stores in `ret_value` what `get` reads of
    /// the object `object` points to: 0, or a negative errno, for which
    /// nothing is stored. NULL is no object, and nowhere to store anything.
    ///
    /// # Safety
    ///
    /// `object` is NULL, or an object of a caller that nothing changes during
    /// the call. `ret_value` is NULL, or valid for the write of a `T`.
    unsafe fn read<T>(
        object: *const Self,
        ret_value: *mut T,
        get: impl FnOnce(&Self) -> Result<T, uapi16_error>,
    ) -> c_int {
        // SAFETY: `object` is NULL or an object nothing changes now, as the
        // caller says.
        let object = unsafe { object.as_ref() };
        // SAFETY: `ret_value` is NULL or valid for the write of a `T`, as the
        // caller says.
        let ret_value = unsafe { Out::new(ret_value) };
        let got = match (object, ret_value.needed()) {
            (Some(object), Ok(ret_value)) => get(object).map(|value| ret_value.store(value)),
            _ => Err(uapi16_error::misuse()),
        };
        ErrorOut::NONE.returned(got)
    }

    /// What a getter of bytes returns that stores where the bytes `get`
    /// finds in the object `object` points to are in `ret_bytes`, and how many
    /// there are in `ret_size`. Both are needed. NULL is no object.
    ///
    /// # Safety
    ///
    /// `object` is NULL, or an object of a caller that nothing changes during
    /// the call. `ret_bytes` is NULL, or valid for the write of a pointer, and
    /// `ret_size` is NULL, or valid for the write of a size.
    unsafe fn read_bytes(
        object: *const Self,
        ret_bytes: *mut *const c_void,
        ret_size: *mut usize,
        get: impl FnOnce(&Self) -> Result<&[u8], uapi16_error>,
    ) -> c_int {
        // SAFETY: `object` is NULL or an object nothing changes now, as the
        // caller says.
        let object = unsafe { object.as_ref() };
        // SAFETY: each of the two is NULL or valid for the write of what is
        // stored there, as the caller says.
        let (ret_bytes, ret_size) = unsafe { (Out::new(ret_bytes), Out::new(ret_size)) };
        let got = match (object, ret_bytes.needed(), ret_size.needed()) {
            (Some(object), Ok(ret_bytes), Ok(ret_size)) => get(object).map(|bytes| {
                ret_bytes.store(bytes.as_ptr().cast());
                ret_size.store(bytes.len());
            }),
            _ => Err(uapi16_error::misuse()),
        };
        ErrorOut::NONE.returned(got)
    }
}

/// Where a read stores the object it read, as getline() takes its buffer.
/// What a caller passes in its `ret_` argument points to NULL, and the read
/// makes a new object there, or to an object of the caller, which the read
/// fills again in place of all it held. A read that has no object to store
/// leaves both alone, so the object stays the caller's whatever the read
/// returns.
#[derive(Debug)]
pub(super) struct Refill<'a, T: Object>(&'a mut *mut T);

impl<'a, T: Object> Refill<'a, T> {
    /// The `ret_object` of a caller, or None where that is NULL.
    ///
    /// # Safety
    ///
    /// `ret_object` is NULL, or aligned and valid for the read and the write
    /// of a pointer for `'a`. That pointer is NULL, or came from
    /// [`Object::into_raw`] and was not freed since. Nothing else uses the
    /// pointer or the object for `'a`.
    pub(super) unsafe fn new(ret_object: *mut *mut T) -> Option<Refill<'a, T>> {
        // SAFETY: `ret_object` is NULL or points to a pointer that can be read
        // and written for `'a` and that nothing else uses then, as the caller
        // says.
        unsafe { ret_object.as_mut() }.map(Refill)
    }

    /// The object of the caller, if it has one.
    pub(super) fn object(&self) -> Option<&T> {
        // SAFETY: the pointer is NULL or an object that was not freed and
        // that nothing else uses for `'a`, as whoever made this said.
        unsafe { (*self.0).as_ref() }
    }

    /// Stores `object`: in the object of the caller, in place of all it
    /// held, or as a new object where the caller has none.
    pub(super) fn store(self, object: T) {
        // SAFETY: the pointer is NULL or an object that was not freed and
        // that nothing else uses for `'a`, as whoever made this said.
        match unsafe { (*self.0).as_mut() } {
            Some(kept) => *kept = object,
            None => *self.0 = object.into_raw(),
        }
    }
}

/// Where a caller holds an object that it hands over to a call, as
/// uapi16_file_object_add_contents_object() takes a contents object. A call
/// that takes the object sets the pointer of the caller to NULL. One that
/// fails leaves both alone, so the object stays the caller's.
#[derive(Debug)]
pub(super) struct Handover<'a, T: Object>(&'a mut *mut T);

impl<'a, T: Object> Handover<'a, T> {
    /// The pointer `pointer` of a caller, or None where that is NULL.
    ///
    /// # Safety
    ///
    /// `pointer` is NULL, or aligned and valid for the read and the write of a
    /// pointer for `'a`. That pointer is NULL, or came from
    /// [`Object::into_raw`] and was not freed since. Nothing else uses the
    /// pointer or the object for `'a`, and the caller uses neither once a
    /// call took the object.
    pub(super) unsafe fn new(pointer: *mut *mut T) -> Option<Handover<'a, T>> {
        // SAFETY: `pointer` is NULL or points to a pointer that can be read
        // and written for `'a` and that nothing else uses then, as the
        // caller says.
        unsafe { pointer.as_mut() }.map(Handover)
    }

    /// The object, if the caller has one there.
    pub(super) fn object(&self) -> Option<&T> {
        // SAFETY: the pointer is NULL or an object that was not freed and
        // that nothing else uses for `'a`, as whoever made this said.
        unsafe { (*self.0).as_ref() }
    }

    /// Takes the object, and sets the pointer of the caller to NULL. None
    /// where the pointer holds none, which stays as it is then.
    pub(super) fn take(self) -> Option<T> {
        let object = NonNull::new(*self.0)?;
        *self.0 = ptr::null_mut();
        // SAFETY: the pointer is not NULL, so it came from Box::into_raw()
        // and was not freed, and nothing else uses it, as whoever made this
        // said. The caller has it no longer: its pointer holds NULL now.
        Some(*unsafe { Box::from_raw(object.as_ptr()) })
    }
}

/// Where a caller holds objects that it hands over to a call all at once,
/// as uapi16_file_object_set_contents() takes contents objects: pointers in
/// a row, as many as the caller says. Every pointer holds an object, and no
/// object is in two of them. A call that takes the objects sets every
/// pointer to NULL. One that fails leaves all of them alone, so the objects
/// stay the caller's.
#[derive(Debug)]
pub(super) struct Handovers<'a, T: Object>(&'a mut [*mut T]);

impl<'a, T: Object> Handovers<'a, T> {
    /// The `count` pointers at `pointers` of a caller. NULL and a count of 0
    /// are none. None for a count that nothing in memory has, for a pointer
    /// that holds NULL and for an object in two pointers.
    ///
    /// # Safety
    ///
    /// `pointers` is NULL, or aligned and valid for the read and the write of
    /// `count` pointers for `'a`, unless `count` is 0 or more than anything
    /// in memory holds. Each pointer is NULL, or came from
    /// [`Object::into_raw`] and was not freed since. Nothing else uses the
    /// pointers or the objects for `'a`, and the caller uses none of the
    /// objects once a call took them.
    pub(super) unsafe fn new(pointers: *mut *mut T, count: usize) -> Option<Handovers<'a, T>> {
        if pointers.is_null() || count == 0 {
            return Some(Handovers(&mut []));
        }
        let size = count.checked_mul(size_of::<*mut T>());
        if size.is_none_or(|size| isize::try_from(size).is_err()) {
            return None;
        }
        // SAFETY: `pointers` is not NULL and the count fits in memory, so it
        // is valid for the read and the write of `count` pointers for `'a`,
        // which nothing else uses then, as the caller says.
        let pointers = unsafe { slice::from_raw_parts_mut(pointers, count) };
        let mut objects = BTreeSet::new();
        for &object in pointers.iter() {
            if object.is_null() || !objects.insert(object) {
                return None;
            }
        }
        Some(Handovers(pointers))
    }

    /// The objects, in the order of their pointers.
    pub(super) fn objects(&self) -> impl Iterator<Item = &T> {
        // SAFETY: every pointer holds an object that is not NULL, as new()
        // found, which was not freed and which nothing else uses for `'a`,
        // as whoever made this said.
        self.0.iter().map(|&object| unsafe { &*object })
    }

    /// Takes the objects, in the order of their pointers, and sets every
    /// pointer of the caller to NULL.
    pub(super) fn take(self) -> Vec<T> {
        let pointers = self.0.iter_mut();
        let taken = pointers.map(|pointer| {
            let object = mem::replace(pointer, ptr::null_mut());
            // SAFETY: the pointer is not NULL, as new() found, so it came
            // from Box::into_raw() and was not freed, and nothing else uses
            // it, as whoever made this said. No other pointer holds it, and
            // the caller has it no longer: its pointer holds NULL now.
            *unsafe { Box::from_raw(object) }
        });
        taken.collect()
    }
}

/// Bytes as a caller passes them: a pointer and how many there are. They
/// stay the caller's pointer until a call reads them, as a string does, see
/// [`Text`]: they can be bytes of the object that the call changes. So the
/// function of a call copies them with the safe reader before it borrows
/// the object to change it, and the unsafe one hands out the bytes
/// themselves.
#[derive(Debug)]
pub(super) struct Bytes<'a>(Option<(*const u8, usize)>, PhantomData<&'a [u8]>);

impl<'a> Bytes<'a> {
    /// The `size` bytes at `data` of a caller. Where `size` is 0 there are
    /// none, and `data` is not looked at. A size over `isize::MAX` is one
    /// that nothing in memory has, so there are no bytes for it, as for
    /// NULL.
    ///
    /// # Safety
    ///
    /// Unless `size` is 0 or over `isize::MAX`, `data` is NULL or valid for
    /// the read of `size` bytes, which do not change for `'a`, but for the
    /// call itself, which can free them once it read them.
    pub(super) unsafe fn new(data: *const c_void, size: usize) -> Bytes<'a> {
        let bytes = match size {
            0 => Some((ptr::null(), 0)),
            _ if data.is_null() || isize::try_from(size).is_err() => None,
            _ => Some((data.cast::<u8>(), size)),
        };
        Bytes(bytes, PhantomData)
    }

    /// The bytes a setter takes: the `size` bytes at `data`, or none at all
    /// for a `data` of NULL, which takes them away whatever the size is.
    ///
    /// # Safety
    ///
    /// `data` is NULL, or as for [`Bytes::new`].
    pub(super) unsafe fn optional(data: *const c_void, size: usize) -> Option<Bytes<'a>> {
        if data.is_null() {
            return None;
        }
        // SAFETY: `data` is not NULL, so it is as for Bytes::new(), as the
        // caller says.
        Some(unsafe { Bytes::new(data, size) })
    }

    /// A copy of the bytes, which have to be there.
    pub(super) fn get(self) -> Result<Vec<u8>, uapi16_error> {
        // SAFETY: the copy is made here, and the reference is gone when this
        // returns.
        unsafe { self.borrow() }.map(<[u8]>::to_vec)
    }

    /// The bytes themselves, which have to be there.
    ///
    /// # Safety
    ///
    /// Nothing frees or changes the bytes while the reference lives, as for
    /// [`Text::borrow`].
    pub(super) unsafe fn borrow(self) -> Result<&'a [u8], uapi16_error> {
        match self.0 {
            None => Err(uapi16_error::misuse()),
            Some((_, 0)) => Ok(&[]),
            // SAFETY: the size is not 0 and not over isize::MAX, and the
            // pointer is not NULL, so it is valid for the read of as many
            // bytes that stay as they are for `'a`, as whoever made the bytes
            // said, and nothing frees them while the reference lives, as the
            // caller says.
            Some((data, size)) => Ok(unsafe { slice::from_raw_parts(data, size) }),
        }
    }
}

/// Extended attributes as a caller passes them: a pointer to the first and
/// how many there are. Their names and values stay the caller's pointers
/// until a call reads them, as a string does, see [`Text`]: they can be
/// those of the object that the call changes.
#[derive(Debug)]
pub(super) struct Xattrs<'a>(*const uapi16_xattr_t, usize, PhantomData<&'a [uapi16_xattr_t]>);

impl<'a> Xattrs<'a> {
    /// The `count` extended attributes at `xattrs` of a caller.
    ///
    /// # Safety
    ///
    /// `xattrs` is NULL, or aligned and valid for the read of `count`
    /// attributes unless `count` is 0 or more than anything in memory holds.
    /// The name and the value of each are as [`Text::new`] and [`Bytes::new`]
    /// take them. None of it changes for `'a`, but for the call itself, which
    /// can free names and values once it read them.
    pub(super) unsafe fn new(xattrs: *const uapi16_xattr_t, count: usize) -> Xattrs<'a> {
        Xattrs(xattrs, count, PhantomData)
    }

    /// A copy of the attributes, by their names, or None for NULL, whatever
    /// the count is. An attribute that uapi16_file_object_add_user_xattr()
    /// would not take, a name that comes twice and a count that nothing in
    /// memory has fail with -EINVAL.
    pub(super) fn copy(self) -> Result<Option<BTreeMap<String, Vec<u8>>>, uapi16_error> {
        let Xattrs(first, count, _) = self;
        if first.is_null() {
            return Ok(None);
        }
        let size = count.checked_mul(size_of::<uapi16_xattr_t>());
        if size.is_none_or(|size| isize::try_from(size).is_err()) {
            return Err(uapi16_error::misuse());
        }
        let mut xattrs = BTreeMap::new();
        for index in 0..count {
            // SAFETY: the pointer is not NULL and the count fits in memory,
            // so the pointer is aligned and valid for the read of `count`
            // attributes, as whoever made this said, and `index` is below
            // that.
            let xattr = unsafe { first.add(index).read() };
            // SAFETY: the name and the value are as Text::new() and
            // Bytes::new() take them, as whoever made this said, and they
            // are read before the call changes anything.
            let (name, value) = unsafe { (Text::new(xattr.name), Bytes::new(xattr.value, xattr.size)) };
            let (name, value) = (text_in(name)?, value.get()?);
            if xattrs.insert(name, value).is_some() {
                return Err(uapi16_error::misuse());
            }
        }
        Ok(Some(xattrs))
    }
}

/// Header fields as a caller passes them: a pointer to the first and how
/// many there are. Their names and values stay the caller's pointers until
/// a call reads them, as a string does, see [`Text`]: they can be those of
/// the object that the call changes.
#[derive(Debug)]
pub(super) struct HttpHeaders<'a>(
    *const uapi16_http_header_t,
    usize,
    PhantomData<&'a [uapi16_http_header_t]>,
);

impl<'a> HttpHeaders<'a> {
    /// The `count` header fields at `headers` of a caller.
    ///
    /// # Safety
    ///
    /// `headers` is NULL, or aligned and valid for the read of `count` header
    /// fields unless `count` is 0 or more than anything in memory holds. The
    /// name and the value of each are as [`Text::new`] takes them. None of it
    /// changes for `'a`, but for the call itself, which can free names and
    /// values once it copied them.
    pub(super) unsafe fn new(headers: *const uapi16_http_header_t, count: usize) -> HttpHeaders<'a> {
        HttpHeaders(headers, count, PhantomData)
    }

    /// A copy of the header fields, in their order, or none for NULL,
    /// whatever the count is. A field that
    /// uapi16_contents_object_add_http_header() would not take, a name that
    /// comes twice, whatever its case, and a count that nothing in memory
    /// has fail with -EINVAL. Each value is copied as [`Text::wiped`] does,
    /// so a call that fails leaves no copy of a value behind that nothing
    /// overwrites.
    pub(super) fn copy(self) -> Result<Vec<(String, WipedString)>, uapi16_error> {
        let HttpHeaders(first, count, _) = self;
        if first.is_null() {
            return Ok(Vec::new());
        }
        let size = count.checked_mul(size_of::<uapi16_http_header_t>());
        if size.is_none_or(|size| isize::try_from(size).is_err()) {
            return Err(uapi16_error::misuse());
        }
        let mut headers = Vec::new();
        for index in 0..count {
            // SAFETY: the pointer is not NULL and the count fits in memory,
            // so the pointer is aligned and valid for the read of `count`
            // header fields, as whoever made this said, and `index` is below
            // that.
            let header = unsafe { first.add(index).read() };
            // SAFETY: the name and the value are as Text::new() takes them,
            // as whoever made this said, and they are read before the call
            // changes anything.
            let (name, value) = unsafe { (Text::new(header.name), Text::new(header.value)) };
            headers.push((text_in(name)?, value.wiped()?));
        }
        // As ContentsObject::set_http_headers() finds a name that comes
        // twice, before the call looks at its process.
        if ContentsObject::name_given_twice(headers.iter().map(|(name, _)| name.as_str())).is_some() {
            return Err(uapi16_error::misuse());
        }
        Ok(headers)
    }
}

/// Extension fields as a caller passes them: a pointer to the first and
/// how many there are. Their names and values stay the caller's pointers
/// until a call reads them, as a string does, see [`Text`]: they can be
/// those of the object that the call changes.
#[derive(Debug)]
pub(super) struct ExtensionList<'a>(*const uapi16_extension_t, usize, PhantomData<&'a [uapi16_extension_t]>);

impl<'a> ExtensionList<'a> {
    /// The `count` extension fields at `extensions` of a caller.
    ///
    /// # Safety
    ///
    /// `extensions` is NULL, or aligned and valid for the read of `count`
    /// extension fields unless `count` is 0 or more than anything in memory
    /// holds. The name and the value of each are as [`Text::new`] takes them.
    /// None of it changes for `'a`, but for the call itself, which can free
    /// names and values once it copied them.
    pub(super) unsafe fn new(extensions: *const uapi16_extension_t, count: usize) -> ExtensionList<'a> {
        ExtensionList(extensions, count, PhantomData)
    }

    /// A copy of the extension fields, by their names: none for NULL and
    /// for a count of 0. A field that uapi16_file_object_add_extension()
    /// would not take, a name that comes twice and a count that nothing in
    /// memory has fail with -EINVAL. The error of a field that is refused,
    /// for a name or a value of NULL as well, names it, by its name, or by
    /// its number where its name is refused.
    pub(super) fn copy(self) -> Result<BTreeMap<ExtensionName, ExtensionValue>, uapi16_error> {
        let ExtensionList(first, count, _) = self;
        let mut extensions = BTreeMap::new();
        if first.is_null() || count == 0 {
            return Ok(extensions);
        }
        let size = count.checked_mul(size_of::<uapi16_extension_t>());
        if size.is_none_or(|size| isize::try_from(size).is_err()) {
            return Err(uapi16_error::misuse());
        }
        for index in 0..count {
            // SAFETY: the pointer is not NULL and the count fits in memory,
            // so the pointer is aligned and valid for the read of `count`
            // extension fields, as whoever made this said, and `index` is
            // below that.
            let field = unsafe { first.add(index).read() };
            // SAFETY: the name and the value are as Text::new() takes them,
            // as whoever made this said, and they are read before the call
            // changes anything.
            let (name, value) = unsafe { (Text::new(field.name), Text::new(field.value)) };
            let name = name.get().and_then(extension_name_in);
            let name = name.map_err(|e| e.in_extension_field(index))?;
            let named = |e: uapi16_error| e.in_extension_field(name.as_str().escape_debug());
            let value = extension_value_in(value).map_err(named)?;
            if extensions.contains_key(&name) {
                return Err(named(uapi16_error::invalid_argument(
                    libc::EINVAL,
                    c"the name comes twice",
                )));
            }
            extensions.insert(name, value);
        }
        Ok(extensions)
    }
}

/// Features as a caller passes them: a pointer to the first and how many
/// there are, as uapi16_manifest_options_set_features() takes them.
#[derive(Clone, Copy, Debug)]
pub(super) struct FeatureList<'a>(*const FeatureNumber, usize, PhantomData<&'a [FeatureNumber]>);

impl<'a> FeatureList<'a> {
    /// The `count` features at `features` of a caller.
    ///
    /// # Safety
    ///
    /// `features` is NULL, or aligned as a `u32` and valid for the read of
    /// `count` features unless `count` is 0 or more than anything in memory
    /// holds. They do not change for `'a`.
    pub(super) unsafe fn new(features: *const FeatureNumber, count: usize) -> FeatureList<'a> {
        FeatureList(features, count, PhantomData)
    }

    /// The features, or none for NULL, whatever the count is, and for a
    /// count of 0. A feature that comes twice is there once. A count that
    /// nothing in memory has and a number that is no feature at all fail
    /// as arguments that the call can't take, wherever they are in the
    /// list. Only then does a feature that this library doesn't have fail,
    /// as one of a later library.
    pub(super) fn features(self) -> Result<Features, uapi16_error> {
        let mut taken = Features::NONE;
        for &feature in self.numbers()? {
            taken |= uapi16_feature_t::added(feature)?;
        }
        Ok(taken)
    }

    /// The features of this library on the list, for a call that keeps the
    /// fields of the features of a list. They fail as features() fails, but
    /// for a feature that this library doesn't have: an object has no fields
    /// of it, so it is left out.
    pub(super) fn known_features(self) -> Result<Features, uapi16_error> {
        let mut known = Features::NONE;
        for &feature in self.numbers()? {
            known |= uapi16_feature_t::rust_of(feature).unwrap_or(Features::NONE);
        }
        Ok(known)
    }

    /// The numbers on the list, none for NULL, whatever the count is, and
    /// for a count of 0. A count that nothing in memory has and a number
    /// that is no feature at all fail as arguments that the call can't
    /// take, wherever they are in the list.
    fn numbers(self) -> Result<&'a [FeatureNumber], uapi16_error> {
        let FeatureList(first, count, _) = self;
        if first.is_null() || count == 0 {
            return Ok(&[]);
        }
        let size = count.checked_mul(size_of::<FeatureNumber>());
        if size.is_none_or(|size| isize::try_from(size).is_err()) {
            return Err(uapi16_error::misuse());
        }
        // SAFETY: the pointer is not NULL and the count fits in memory, so
        // the pointer is aligned and valid for the read of `count` features,
        // which do not change for `'a`, as whoever made this said.
        let numbers = unsafe { slice::from_raw_parts(first, count) };
        if numbers.iter().any(|&feature| uapi16_feature_t::is_none(feature)) {
            return Err(uapi16_error::misuse());
        }
        Ok(numbers)
    }
}

/// Where a call stores a value, as a caller passes it in one of its `ret_`
/// arguments: NULL, or a pointer that the call stores the value in.
#[derive(Debug)]
pub(super) struct Out<'a, T>(*mut T, PhantomData<&'a mut T>);

impl<'a, T> Out<'a, T> {
    /// The `ret_` argument `to` of a caller.
    ///
    /// # Safety
    ///
    /// `to` is NULL, or aligned and valid for the write of a `T` for `'a`.
    pub(super) unsafe fn new(to: *mut T) -> Out<'a, T> {
        Out(to, PhantomData)
    }

    /// The same, and a misuse where the caller passed NULL.
    pub(super) fn needed(self) -> Result<Out<'a, T>, uapi16_error> {
        if self.0.is_null() {
            return Err(uapi16_error::misuse());
        }
        Ok(self)
    }

    /// Stores `value`, unless the caller passed NULL.
    pub(super) fn store(self, value: T) {
        if !self.0.is_null() {
            // SAFETY: the pointer is not NULL, so it is valid for the write of
            // a `T`, as whoever made it said.
            unsafe { self.0.write(value) };
        }
    }
}

/// The verifier of a writer of the C API, as the writer of the crate holds
/// it: ops->signed_part and ops->verify with their `userdata`, which run
/// inside the calls of that writer only. The writer judges the object of
/// its caller with ops->verify in the call that is given it, see
/// [`Writer::write_signature_judged`]. The one that a writer is made with
/// has neither, and stays until uapi16_writer_set_verifier() or
/// uapi16_manifest_writer_set_verifier() sets one in its place.
#[derive(Debug)]
pub(super) struct WriterOps {
    signed_part: SignedPartFn,
    verify: VerifyFn,
}

impl WriterOps {
    /// The verifier with the callbacks `signed_part` and `verify`.
    pub(super) fn new(signed_part: SignedPartFn, verify: VerifyFn) -> WriterOps {
        WriterOps { signed_part, verify }
    }

    /// The verifier of a writer that has none yet, which takes nothing.
    pub(super) fn none() -> WriterOps {
        WriterOps::new(SignedPartFn::none(), VerifyFn::none())
    }

    /// What ops->verify says of the signature object `object` of the
    /// caller, see [`VerifyFn::verdict_of`].
    pub(super) fn verdict_of(&self, object: &uapi16_signature_object) -> Result<Verdict, Error> {
        self.verify.verdict_of(object)
    }
}

impl Write for WriterOps {
    fn write(&mut self, piece: &[u8]) -> io::Result<usize> {
        self.signed_part.write(piece)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Strings as a caller passes a list of them: a pointer to the first and
/// how many there are, as uapi16_reader_set_verifier() takes the
/// mechanisms of a verifier. They stay the caller's pointers until a call
/// reads them, as a string does, see [`Text`].
#[derive(Debug)]
pub(super) struct TextList<'a>(*const *const c_char, usize, PhantomData<&'a [*const c_char]>);

impl<'a> TextList<'a> {
    /// The `count` strings at `texts` of a caller.
    ///
    /// # Safety
    ///
    /// `texts` is NULL, or aligned and valid for the read of `count`
    /// pointers unless `count` is 0 or more than anything in memory holds.
    /// Each is as [`Text::new`] takes it. None of it changes for `'a`, but
    /// for the call itself, which can free the strings once it copied them.
    pub(super) unsafe fn new(texts: *const *const c_char, count: usize) -> TextList<'a> {
        TextList(texts, count, PhantomData)
    }

    /// Copies of the strings, in their order, each UTF-8. NULL is none, and
    /// fails, whatever the count, as do a string that is NULL or not UTF-8
    /// and a count that nothing in memory has. A count of 0 is no string.
    pub(super) fn copy(self) -> Result<Vec<String>, uapi16_error> {
        let TextList(first, count, _) = self;
        if first.is_null() {
            return Err(uapi16_error::misuse());
        }
        let size = count.checked_mul(size_of::<*const c_char>());
        if size.is_none_or(|size| isize::try_from(size).is_err()) {
            return Err(uapi16_error::misuse());
        }
        let mut texts = Vec::new();
        for index in 0..count {
            // SAFETY: the pointer is not NULL and the count fits in memory,
            // so the pointer is aligned and valid for the read of `count`
            // pointers, as whoever made this said, and `index` is below
            // that.
            let text = unsafe { first.add(index).read() };
            // SAFETY: the string is as Text::new() takes it, as whoever made
            // this said, and it is read before the call changes anything.
            texts.push(text_in(unsafe { Text::new(text) })?);
        }
        Ok(texts)
    }
}

/// The verifier ops of a caller, as uapi16_reader_set_verifier() takes them:
/// a pointer, and the size the caller says its struct has, which can be
/// smaller or larger than that of the library. So no reference to one is
/// ever made: a call copies what the library knows of it into a struct of
/// its own, as copy_struct_from_user() does.
#[derive(Debug)]
pub(super) struct CallerOps<'a> {
    from: *const u8,
    size: usize,
    borrowed: PhantomData<&'a [u8]>,
}

impl<'a> CallerOps<'a> {
    /// The size of the first uapi16_verifier_ops_t, which every library
    /// takes: up to the end of its last field. A field that is added later
    /// goes after that one, and this stays what it is.
    pub(super) const SIZE_VER0: usize =
        mem::offset_of!(uapi16_verifier_ops_t, verify) + size_of::<uapi16_verify_fn_t>();

    /// The ops `from` of a caller, which are `size` bytes long.
    ///
    /// # Safety
    ///
    /// Unless `from` is NULL, or `size` is below
    /// [`CallerOps::SIZE_VER0`] or above isize::MAX, which nothing in memory
    /// has, `from` is valid for the read of `size` bytes, which do not
    /// change for `'a`. Those of the struct of the library are its two
    /// callbacks, each NULL or a function.
    pub(super) unsafe fn new(from: *const uapi16_verifier_ops_t, size: usize) -> CallerOps<'a> {
        CallerOps {
            from: from.cast(),
            size,
            borrowed: PhantomData,
        }
    }

    /// A copy of the ops, and whether the struct of the caller is larger
    /// than that of the library and sets a field this library doesn't
    /// know: a byte past the struct of the library that is not 0. A call
    /// refuses that with -E2BIG, after what it refuses with -EINVAL. Fails
    /// with -EINVAL for NULL, and for a size below that of the first
    /// struct or one that nothing in memory has. A smaller struct of an
    /// earlier header has the fields it lacks NULL.
    pub(super) fn read(self) -> Result<(uapi16_verifier_ops_t, bool), uapi16_error> {
        if self.from.is_null() || self.size < CallerOps::SIZE_VER0 || isize::try_from(self.size).is_err() {
            return Err(uapi16_error::misuse());
        }
        let known = self.size.min(size_of::<uapi16_verifier_ops_t>());
        let mut ops = uapi16_verifier_ops_t::default();
        // SAFETY: the struct of the caller is valid for the read of its
        // size, as whoever made this said, and `known` is no more than
        // that, and no more than the struct of the library, which is a
        // local. The bytes are those of the callbacks of the struct of
        // the caller, which has the layout of the library's up to its
        // size, each NULL or a function, and those of a struct that is
        // cut short are past `known`, where the local is NULL.
        unsafe { ptr::copy_nonoverlapping(self.from, (&raw mut ops).cast::<u8>(), known) };
        let later = (known..self.size).any(|offset| {
            // SAFETY: the offset is below the size of the struct of the
            // caller, which is valid for the read of that many bytes, as
            // whoever made this said.
            let byte = unsafe { self.from.add(offset).read() };
            byte != 0
        });
        Ok((ops, later))
    }
}

/// Where uapi16_file_object_next_source() stores a source: the
/// uapi16_source_t of a caller, of the size the caller says it has, which
/// can be smaller or larger than that of the library. So no reference to
/// one is ever made: each field is written through the pointer of the
/// caller where it fits, as copy_struct_to_user() fills a struct.
#[derive(Debug)]
pub(super) struct SourceOut<'a> {
    to: *mut u8,
    size: usize,
    borrowed: PhantomData<&'a mut [u8]>,
}

impl<'a> SourceOut<'a> {
    /// The size of the first uapi16_source_t, which every library takes:
    /// up to the end of its last field. A field that is added later goes
    /// after that one, and this stays what it is.
    pub(super) const SIZE_VER0: usize =
        mem::offset_of!(uapi16_source_t, data_sha256) + size_of::<uapi16_sha256_digest_t>();

    /// The uapi16_source_t `to` of a caller, which is `size` bytes long.
    /// NULL is none, and neither is a size below [`SourceOut::SIZE_VER0`]
    /// nor one above isize::MAX, which nothing in memory has.
    ///
    /// # Safety
    ///
    /// Unless the size is one of no struct, `to` is NULL or valid for the
    /// write of `size` bytes for `'a`, which nothing else reads or writes
    /// then.
    pub(super) unsafe fn new(to: *mut uapi16_source_t, size: usize) -> Result<SourceOut<'a>, uapi16_error> {
        if to.is_null() || size < SourceOut::SIZE_VER0 || isize::try_from(size).is_err() {
            return Err(uapi16_error::misuse());
        }
        Ok(SourceOut {
            to: to.cast(),
            size,
            borrowed: PhantomData,
        })
    }

    /// Writes `value` at `offset`, if it fits, and says whether it did.
    fn put<T: Copy>(&mut self, offset: usize, value: T) -> bool {
        if offset.checked_add(size_of::<T>()).is_none_or(|end| end > self.size) {
            return false;
        }
        // SAFETY: the bytes from `offset` up to the end of the value are
        // inside the struct of the caller, which is valid for their write,
        // as whoever made this said. An unaligned write needs no alignment.
        unsafe { self.to.add(offset).cast::<T>().write_unaligned(value) };
        true
    }

    /// Stores `source` as copy_struct_to_user() fills a struct of its
    /// caller: each field that fits into the struct of the caller is
    /// written, and its bit of the mask is set where `source` has it set.
    /// Everything else in that struct is cleared: what lies between the
    /// fields, the fields that don't fit, and the bytes after the last one.
    pub(super) fn store(mut self, source: uapi16_source_t) {
        use uapi16_source_has_t as Has;
        // SAFETY: the struct of the caller is valid for the write of its
        // size, as whoever made this said.
        unsafe { ptr::write_bytes(self.to, 0, self.size) };
        // Writes the fields of `source` that fit, and says whether all of
        // them did.
        macro_rules! put {
            ($($field:ident),+) => {
                [$(self.put(mem::offset_of!(uapi16_source_t, $field), source.$field)),+]
                    .into_iter()
                    .all(|fits| fits)
            };
        }
        put!(index, kind, flags, refused, offset, stored_offset, cut_offset);
        // The fields of each bit of the mask, which it gets where they fit.
        let fits = [
            (put!(file), Has::UAPI16_SOURCE_HAS_FILE),
            (put!(url, n_http_headers), Has::UAPI16_SOURCE_HAS_URL),
            (put!(literal, literal_size), Has::UAPI16_SOURCE_HAS_LITERAL),
            (put!(encoding), Has::UAPI16_SOURCE_HAS_ENCODING),
            (put!(encoded_size), Has::UAPI16_SOURCE_HAS_ENCODED_SIZE),
            (put!(encoded_sha256), Has::UAPI16_SOURCE_HAS_ENCODED_SHA256),
            (put!(original_size), Has::UAPI16_SOURCE_HAS_ORIGINAL_SIZE),
            (put!(original_sha256), Has::UAPI16_SOURCE_HAS_ORIGINAL_SHA256),
            (put!(stored_size), Has::UAPI16_SOURCE_HAS_STORED_SIZE),
            (put!(stored_sha256), Has::UAPI16_SOURCE_HAS_STORED_SHA256),
            (put!(decoded_size), Has::UAPI16_SOURCE_HAS_DECODED_SIZE),
            (put!(decoded_sha256), Has::UAPI16_SOURCE_HAS_DECODED_SHA256),
            (put!(data_size), Has::UAPI16_SOURCE_HAS_DATA_SIZE),
            (put!(data_sha256), Has::UAPI16_SOURCE_HAS_DATA_SHA256),
        ];
        let fitting = fits.into_iter().filter(|&(fit, _)| fit);
        let mask = fitting.fold(0, |mask, (_, bit)| mask | (source.mask & bit as u64));
        self.put(mem::offset_of!(uapi16_source_t, mask), mask);
    }
}

/// The struct of a caller that `bytes` is, of the size of `bytes`, which
/// can be smaller than [`SourceOut::SIZE_VER0`].
#[cfg(test)]
impl<'a> From<&'a mut [u8]> for SourceOut<'a> {
    fn from(bytes: &'a mut [u8]) -> SourceOut<'a> {
        SourceOut {
            to: bytes.as_mut_ptr(),
            size: bytes.len(),
            borrowed: PhantomData,
        }
    }
}
