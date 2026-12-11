// SPDX-License-Identifier: LGPL-2.1-or-later
//! The C API of the crate, which the feature `capi` adds: what uapi16.h
//! declares. cbindgen writes that header from this module, see cbindgen.toml:
//! the types, the enums with their numbers, the functions, and the comments
//! on them, which are written for callers in C. The rules that hold for
//! every function are in the comment at the top of the header, which
//! cbindgen.toml has.
//!
//! With the feature, this module has unsafe code as well, next to the
//! modules ioctl, nss and wipe and the one cast of the module name. A
//! caller in C hands over pointers and numbers, and nothing can check what
//! a pointer leads to. So every function takes this on trust, which the
//! SAFETY comments call the rules of the caller:
//!
//! - A pointer is aligned for what it points to, but for the `ret_source`
//!   of uapi16_file_object_next_source(), which is written as bytes.
//! - An object is NULL, or a pointer that a function of this module
//!   returned and that was not freed since. No two calls use an object at
//!   the same time, except for calls that only read it: those of reports
//!   and errors, and of a file object that nothing changes and of the
//!   contents objects it lends. An object that a function lends, the root
//!   of uapi16_reader_root() and a contents object of
//!   uapi16_file_object_contents_object(), goes to calls that only read
//!   it, and only for as long as that function says.
//! - A string is NULL, or points to bytes that end in a NUL and that do
//!   not change during the call.
//! - Bytes are a pointer and a size. Unless the size is 0, the pointer is
//!   NULL or valid for the read of that many bytes, which do not change
//!   during the call.
//! - An object that a caller hands over, the `contents` of
//!   uapi16_file_object_add_contents_object(), is NULL, or valid for the read
//!   and the write of a pointer, and that pointer is NULL or an object, as
//!   above. The `contents` of uapi16_file_object_set_contents(), which
//!   hands over `n_contents` objects at once, is the same with `n_contents`
//!   pointers in a row, unless that count is 0 or more than anything in
//!   memory holds. The caller uses an object no more once a call took it.
//! - A list of features, extended attributes, HTTP header fields or
//!   extension fields is NULL, or aligned for its elements and valid for
//!   the read of as many as its count says, unless that count is 0 or more
//!   than anything in memory holds. The strings and the bytes its elements
//!   point to are as above, and none of it changes during the call.
//! - Every `ret_` argument is NULL, or valid for the write of what it is
//!   for. The `ret_object` and the `ret_signature` of the two functions
//!   that read from a reader are valid for the read of a pointer as well,
//!   and that pointer is NULL or an object, as above. The `ret_source` of
//!   uapi16_file_object_next_source() is valid for the write of the
//!   `size` bytes the call is given, and its `cursor` is NULL or valid for
//!   the read and the write of a size, which is none of those bytes.
//!   Nothing else reads or writes either during the call.
//! - `reterr_error` is NULL, or valid for the read and the write of a
//!   pointer that nothing else uses during the call. A caller is told that
//!   it points to NULL then.
//! - A descriptor that is not negative is open and stays open during the
//!   call. One that an object keeps stays open until the object is freed.
//!
//! Everything else is checked before it is used: an object, a string,
//! bytes, a list, an object handed over or a `ret_` argument that is NULL,
//! a `reterr_error` that points to anything but NULL, a descriptor that is
//! negative, the size of a source, a feature, a flag, a bit or a number
//! that nothing here knows, a name of a file object that is not UTF-8 or
//! that is none for another reason, a name of a new file that names none,
//! and an object that is handed over twice at once. The pointers are
//! turned into references, borrowed descriptors, strings and slices where
//! a function begins, a string, bytes and a list where a call reads them,
//! in [`Descriptor`], [`Text`], [`Bytes`], [`FeatureList`], [`Xattrs`],
//! [`HttpHeaders`], [`ExtensionList`], [`Out`], [`Refill`],
//! [`Handover`], [`Handovers`], [`ErrorOut`] and [`Object`], and
//! everything after that is safe code. The function of a call copies the
//! strings and the bytes it is given before it borrows an object to change
//! it, as they can be those of the object the call changes, which may free
//! them, and the method that makes the change takes the copies. A function
//! that can't afford a copy, or whose call changes nothing, borrows them
//! with an unsafe function of [`Text`] or [`Bytes`] instead, and says why
//! nothing frees them while it borrows them. The exceptions are
//! [`Lent`], which holds a descriptor that a caller lends to an object,
//! [`LentBytes`], which holds the bytes a caller lends to a reader,
//! [`SourceOut`], which writes a source of a caller a part at a time,
//! since it can be shorter or longer than the library's, and two types
//! that have nothing of a caller: [`ForkCheck`], which maps the page that
//! tells a child of a fork(), and [`OnceBox`], which keeps what is made
//! once.
//!
//! A panic does not unwind into C: a function with the C ABI aborts the
//! process instead. So does an allocation that fails.

#![deny(unsafe_op_in_unsafe_fn)]
#![warn(clippy::undocumented_unsafe_blocks)]
// The types, the enumerators and the functions have the names C has for
// them.
#![allow(non_camel_case_types)]

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{c_char, c_int, c_void, CStr, CString, OsString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::marker::PhantomData;
use std::mem;
use std::num::{NonZeroU64, NonZeroUsize};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::PathBuf;
use std::ptr::{self, NonNull};
use std::slice;
use std::sync::atomic::{self, AtomicBool, AtomicPtr, AtomicUsize};
use std::sync::Arc;

use rustix::fs::IFlags;

use crate::error::{Error, ErrorKind, Field, ManifestProblem};
use crate::extension::Extensions;
use crate::ioctl::DosAttributes;
use crate::name::NamePair;
use crate::record_decoder::{Subject, Vacant, ROOT_RECORD};
use crate::sys::NewFile;
use crate::verify::{Gate, WriterVerifier};
use crate::wipe::{WipedCString, WipedString};
use crate::Object as ReadObject;
use crate::{
    Accept, AddFlags, Complete, ContentsLocation, ContentsObject, ExtensionName, ExtensionValue, ExtensionValueError,
    FatSerial, Features, Fed, FileObject, FilePath, FilePathBuf, FileSystemIdentity, FinishUnsignedError, GptPartition,
    InodeAttributes, InodeType, ManifestOptions, ManifestReport, ManifestWriter, Mode, Name, NameBuf, NameProblem,
    Order, Reader, Refused, RootObject, Sha256, Sha256Context, SignatureObject, SignatureVerified,
    SignedManifestWriter, Source, SourceLocation, Uuid, Validity, ValidityWindow, Verdict, VerifyFlags, Writer,
};

mod finishing;
mod lend;
mod once_box;
mod pointers;
mod process;
mod runs;

// cbindgen writes the functions and the constants of uapi16.h in the
// order it reads them: those of this file first, then those of each
// module in the order of the mod lines. So a module with functions comes
// where its functions are in the header, and a blank line keeps rustfmt
// from sorting them.
mod manifest_options;

mod manifest_writer;

mod manifest_report;

mod reader;

mod writer;

mod signature_object;

mod file_object;

mod contents_object;

mod sha256_context;

mod types;

mod error;

#[cfg(test)]
mod tests;

use self::contents_object::*;
use self::error::*;
use self::file_object::*;
use self::finishing::*;
use self::lend::{Descriptor, Lent, LentBytes};
use self::manifest_options::*;
use self::manifest_report::*;
use self::manifest_writer::*;
use self::once_box::*;
use self::pointers::*;
use self::process::*;
use self::reader::*;
use self::runs::*;
use self::signature_object::*;
use self::types::*;
