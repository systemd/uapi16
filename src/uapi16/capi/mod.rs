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
//! - An object is NULL, or a pointer that a function of this module
//!   returned and that was not freed since. No two calls use an object at
//!   the same time, except for calls that only read it: those of reports
//!   and errors, and of a file object that nothing changes.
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
//! - A list of features, the `features` of
//!   uapi16_manifest_options_set_features() and of the calls like it, is
//!   NULL, or aligned as a uapi16_feature_t and valid for the read of
//!   `n_features` features, unless that count is 0 or more than anything
//!   in memory holds. They do not change during the call.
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
//! a function begins, a string, bytes and a list of features where a call
//! reads them, in [`Descriptor`], [`Text`], [`Bytes`], [`FeatureList`],
//! [`Place`], [`Refill`], [`Handover`], [`Handovers`], [`ErrorPlace`] and
//! [`Object`], and everything after that is safe code. The exceptions are
//! [`Lent`], which holds a descriptor that a caller lends to an object,
//! [`LentBytes`], which holds the bytes a caller lends to a reader,
//! [`SourcePlace`], which writes a source of a caller a part at a time,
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
use std::ffi::{c_char, c_int, c_void, CStr, CString, OsStr};
use std::fs::File;
use std::io::{self, Read, Write};
use std::marker::PhantomData;
use std::mem;
use std::num::{NonZeroU64, NonZeroUsize};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{self, NonNull};
use std::slice;
use std::sync::atomic::{self, AtomicBool, AtomicPtr, AtomicUsize};
use std::sync::Arc;

use rustix::fs::IFlags;

use crate::decoder::Object as ReadObject;
use crate::error::{Error, ErrorKind, Field, ManifestProblem, TreeProblem, ValidityProblem};
use crate::ioctl::DosAttributes;
use crate::name::NamePair;
use crate::record_decoder::{Subject, ROOT_RECORD};
use crate::sys::NewFile;
use crate::wipe::WipedCString;
use crate::{
    Accept, AddFlags, ContentsLocation, ContentsObject, FatSerial, Features, Fed, FileObject, FilePath,
    FileSystemIdentity, GptPartition, InodeAttributes, InodeType, ManifestOptions, ManifestReport, ManifestWriter,
    Mode, Name, NameProblem, Order, Reader, Refused, RootObject, Sha256, Sha256Context, SignatureObject,
    SignedManifestWriter, Source, SourceLocation, Uuid, Validity, ValidityWindow, WithTree, Writer,
};

mod finishing;
mod lend;
mod once_box;
mod pointers;
mod process;

// cbindgen writes the functions and the constants of uapi16.h in the
// order it reads them: those of this file first, then those of each
// module in the order of the mod lines. So a module with functions comes
// where its functions are in the header, and a blank line keeps rustfmt
// from sorting them.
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
use self::once_box::*;
use self::pointers::*;
use self::process::*;
use self::types::*;

/// How a manifest writer writes a manifest: the features it records and
/// whether a new file is synced. Made by uapi16_manifest_options_new(),
/// which gives the default features and does not sync, and freed by
/// uapi16_manifest_options_free().
#[derive(Debug)]
struct uapi16_manifest_options {
    options: ManifestOptions,
    process: Process,
}

impl Object for uapi16_manifest_options {}

impl uapi16_manifest_options {
    /// New options, of this process.
    fn new() -> uapi16_manifest_options {
        uapi16_manifest_options {
            options: ManifestOptions::new(),
            process: Process::current(),
        }
    }

    /// What uapi16_manifest_options_set_features() does, for the features
    /// of its list.
    fn set_features(&mut self, features: Features) -> Result<(), uapi16_error> {
        self.process.check()?;
        self.options.features(features);
        Ok(())
    }

    /// What uapi16_manifest_options_add_feature() does with the feature
    /// with the number `feature`.
    fn add_feature(&mut self, feature: FeatureNumber) -> Result<(), uapi16_error> {
        let feature = uapi16_feature_t::added(feature)?;
        self.process.check()?;
        self.options.features(self.options.features | feature);
        Ok(())
    }

    /// What uapi16_manifest_options_remove_feature() does with the feature
    /// with the number `feature`. One that this library doesn't have is
    /// off anyway.
    fn remove_feature(&mut self, feature: FeatureNumber) -> Result<(), uapi16_error> {
        let feature = uapi16_feature_t::removed(feature)?;
        self.process.check()?;
        let kept = self.options.features.without(feature.unwrap_or(Features::NONE));
        self.options.features(kept);
        Ok(())
    }

    /// What uapi16_manifest_options_set_sync() does.
    fn set_sync(&mut self, sync: bool) -> Result<(), uapi16_error> {
        self.process.check()?;
        self.options.sync(sync);
        Ok(())
    }

    /// The name of a new file as a caller passes it in `name`: a path,
    /// which is taken as the bytes it is, as Rust takes a `Path`, and not
    /// as UTF-8, as the other strings that go in are. A name that names no
    /// file below a directory is refused here, as an argument that is not
    /// valid, before anything is looked up.
    fn file_name(name: Text<'_>) -> Result<&Path, uapi16_error> {
        let name = Path::new(OsStr::from_bytes(name.get()?.to_bytes()));
        if NewFile::split(name).is_none() {
            return Err(uapi16_error::misuse());
        }
        Ok(name)
    }

    /// What uapi16_manifest_writer_create_at() does. The writer has `dir`
    /// on loan: a file whose name has one component and what else the
    /// writer keeps in the directory of the file use `dir` itself.
    ///
    /// # Safety
    ///
    /// `dir` stays open until the writer this returns is dropped.
    unsafe fn create_at(&self, dir: Descriptor<'_>, name: Text<'_>) -> Result<uapi16_manifest_writer, uapi16_error> {
        let name = uapi16_manifest_options::file_name(name)?;
        // SAFETY: the writer keeps the `Lent` until it is dropped, and the
        // descriptor stays open for that long, as the caller says.
        let dir = unsafe { dir.lend::<Arc<OwnedFd>>() }?;
        self.process.check()?;
        let created = self.options.create_at_lent(&dir, name);
        let writer = created.map_err(|e| uapi16_error::from(e).of_new_file())?;
        Ok(uapi16_manifest_writer::new(writer.map_out(Output::NewFile), Some(dir)))
    }

    /// What uapi16_manifest_writer_open() does. The writer has `fd` on
    /// loan, and writes the manifest to it.
    ///
    /// # Safety
    ///
    /// `fd` stays open until the writer this returns is dropped.
    unsafe fn open(&self, fd: Descriptor<'_>) -> Result<uapi16_manifest_writer, uapi16_error> {
        // SAFETY: the writer keeps the `Lent` until it is dropped, and the
        // descriptor stays open for that long, as the caller says.
        let out = unsafe { fd.lend::<File>() }?;
        self.process.check()?;
        let writer = self.options.open(Output::Descriptor(out))?;
        Ok(uapi16_manifest_writer::new(writer, None))
    }
}

/// Takes the files a manifest lists, and writes the manifest once it has
/// them all. Made by uapi16_manifest_writer_create_at() and
/// uapi16_manifest_writer_open(), and freed by
/// uapi16_manifest_writer_free().
///
/// The calls come in an order: the adds, of which the walk of
/// uapi16_manifest_writer_add_tree() comes once, then
/// uapi16_manifest_writer_finish_signed_part() where the manifest is signed,
/// and uapi16_manifest_writer_add_signature() any number of times, then
/// uapi16_manifest_writer_finish(). A call out of that order fails with
/// -EINVAL, and changes nothing.
///
/// The manifest lists its file objects in the code point order, and
/// declares it, whatever order the adds came in. Two equal file objects
/// under one name are listed once. A directory added twice is listed with
/// what the first add said of it. Two other files under one name, also a
/// directory and a file that is none, are UAPI16_ERROR_DUPLICATE, from
/// uapi16_manifest_writer_finish().
///
/// An add that fails leaves the writer as it was, as if the add had not
/// been.
struct uapi16_manifest_writer {
    /// The writer, until uapi16_manifest_writer_finish() takes it, and
    /// what that came to after that. A walk that failed ends it, and
    /// uapi16_manifest_writer_finish_signed_part() that failed finishes it
    /// with its error.
    writer: Finishing<WriterStage, ManifestReport>,
    /// The directory the caller lent to uapi16_manifest_writer_create_at(),
    /// in which the new file gets its name. The writer shares it, and is
    /// dropped before it: it comes first.
    directory: Option<Lent<Arc<OwnedFd>>>,
    /// What uapi16_manifest_writer_finish_signed_part() came to, once it was
    /// called, which a call that comes again returns.
    signed_part: Option<Result<ManifestReport, uapi16_error>>,
    process: Process,
}

/// What a writer of a manifest of the C API writes to.
#[derive(Debug)]
enum Output {
    /// The new file of uapi16_manifest_writer_create_at(), which gets its
    /// name when the writer finishes.
    NewFile(File),
    /// The descriptor the caller lent to uapi16_manifest_writer_open().
    Descriptor(Lent<File>),
}

impl Output {
    /// The file the manifest goes to. A `&File` writes as a `File` does.
    fn file(&self) -> &File {
        match self {
            Output::NewFile(file) => file,
            Output::Descriptor(file) => file,
        }
    }
}

impl Write for Output {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.file().write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file().flush()
    }
}

/// A writer of a manifest of the C API, at the stage its calls brought it
/// to. The Rust API has the order of the calls in its types, and the C
/// API checks it here.
enum WriterStage {
    /// It takes adds and one walk.
    Adding(ManifestWriter<Output>),
    /// It took the walk, see uapi16_manifest_writer_add_tree(), and takes
    /// adds.
    Walked(ManifestWriter<Output, WithTree>),
    /// Its signed part is written, see
    /// uapi16_manifest_writer_finish_signed_part(), and it takes signature
    /// objects.
    Signed(SignedManifestWriter<Output>),
}

impl WriterStage {
    /// [`ManifestWriter::add_object`], which comes before the signed part.
    fn add_object(&mut self, object: &FileObject) -> Result<(), uapi16_error> {
        match self {
            WriterStage::Adding(writer) => Ok(writer.add_object(object)?),
            WriterStage::Walked(writer) => Ok(writer.add_object(object)?),
            WriterStage::Signed(_) => Err(uapi16_error::misuse()),
        }
    }

    /// [`ManifestWriter::add_root`], which comes before the signed part.
    /// The root that is refused is the one of the error.
    fn add_root(&mut self, root: &RootObject) -> Result<(), uapi16_error> {
        let added = match self {
            WriterStage::Adding(writer) => writer.add_root(root),
            WriterStage::Walked(writer) => writer.add_root(root),
            WriterStage::Signed(_) => return Err(uapi16_error::misuse()),
        };
        added.map_err(|e| uapi16_error::from(e).of_root())
    }

    /// [`ManifestWriter::finish_signed_part`] with `callback`: the
    /// writer of [`WriterStage::Signed`] and its report.
    fn finish_signed_part(
        self,
        callback: &mut SignedPartFn,
    ) -> Result<(SignedManifestWriter<Output>, ManifestReport), Error> {
        match self {
            WriterStage::Adding(writer) => writer.finish_signed_part(callback),
            WriterStage::Walked(writer) => writer.finish_signed_part(callback),
            WriterStage::Signed(_) => unreachable!("a writer finishes its signed part once"),
        }
    }

    /// [`SignedManifestWriter::add_signature`], which comes once the
    /// signed part is written.
    fn add_signature(&mut self, signature: &SignatureObject) -> Result<(), uapi16_error> {
        match self {
            WriterStage::Signed(writer) => Ok(writer.add_signature(signature)?),
            WriterStage::Adding(_) | WriterStage::Walked(_) => Err(uapi16_error::misuse()),
        }
    }

    /// [`ManifestWriter::finish`], or [`SignedManifestWriter::finish`]
    /// where the signed part is written. Returns the report. What the
    /// manifest was written to is done with here: the new file is closed,
    /// and the descriptor of the caller is left open.
    fn finish(self) -> Result<ManifestReport, Error> {
        let finished = match self {
            WriterStage::Adding(writer) => writer.finish(),
            WriterStage::Walked(writer) => writer.finish(),
            WriterStage::Signed(writer) => writer.finish(),
        };
        Ok(finished?.1)
    }

    /// [`ManifestWriter::abandon`] and [`SignedManifestWriter::abandon`].
    fn abandon(self) {
        match self {
            WriterStage::Adding(writer) => writer.abandon(),
            WriterStage::Walked(writer) => writer.abandon(),
            WriterStage::Signed(writer) => writer.abandon(),
        }
    }
}

impl Object for uapi16_manifest_writer {}

impl uapi16_manifest_writer {
    /// The writer of this process for `writer`, which writes to a new file
    /// in the directory `directory` that the caller lent, or to the
    /// descriptor of the caller where that is None.
    fn new(writer: ManifestWriter<Output>, directory: Option<Lent<Arc<OwnedFd>>>) -> uapi16_manifest_writer {
        uapi16_manifest_writer {
            writer: Finishing::Open(WriterStage::Adding(writer)),
            directory,
            signed_part: None,
            process: Process::current(),
        }
    }

    /// The writer, unless it is finished: one that is takes nothing more.
    fn writer(&mut self) -> Result<&mut WriterStage, uapi16_error> {
        self.writer.working()
    }

    /// What uapi16_manifest_writer_add_object() does. A call that is not
    /// valid fails for that in another process and on a writer that is
    /// finished as well.
    fn add_object(&mut self, object: &uapi16_file_object) -> Result<(), uapi16_error> {
        self.process.check()?;
        object.process.check()?;
        let writer = self.writer()?;
        if object.is_root() {
            writer.add_root(&object.to_root()?)
        } else {
            writer.add_object(object.as_file(None)?)
        }
    }

    /// What uapi16_manifest_writer_add_tree() does. A writer that took a
    /// walk or wrote its signed part takes none. A `top` that no walk can
    /// start at, such as one that is not a directory, fails before the
    /// walk, and the writer comes back as it was. A walk that fails ends
    /// the writer. A flag of a later library comes after a descriptor that
    /// is none, which no library takes.
    fn add_tree(&mut self, top: Descriptor<'_>, flags: uapi16_add_flags_t) -> Result<(), uapi16_error> {
        let top = top.borrow()?;
        let flags = AddFlags::from_bits(flags)?;
        self.process.check()?;
        let writer = match self.writer.take()? {
            WriterStage::Adding(writer) => writer,
            stage => {
                self.writer = Finishing::Open(stage);
                return Err(uapi16_error::misuse());
            }
        };
        match writer.add_tree(top, flags) {
            Ok(walked) => {
                self.writer = Finishing::Open(WriterStage::Walked(walked));
                Ok(())
            }
            Err(e) => {
                let (error, writer) = e.into_parts();
                if let Some(writer) = writer {
                    self.writer = Finishing::Open(WriterStage::Adding(writer));
                }
                Err(error.into())
            }
        }
    }

    /// What uapi16_manifest_writer_finish_signed_part() does, with
    /// `callback`. One that comes again returns what the first one came
    /// to. One that fails finishes the writer with its error.
    fn finish_signed_part(&mut self, mut callback: SignedPartFn) -> Result<uapi16_manifest_report, uapi16_error> {
        self.process.check()?;
        if let Some(ended) = &self.signed_part {
            return Ok(uapi16_manifest_report { report: ended.clone()? });
        }
        match self.writer.take()?.finish_signed_part(&mut callback) {
            Ok((writer, report)) => {
                self.writer = Finishing::Open(WriterStage::Signed(writer));
                self.signed_part = Some(Ok(report));
                Ok(uapi16_manifest_report { report })
            }
            Err(e) => {
                let e = uapi16_error::from(e);
                self.writer = Finishing::Finished(Err(e.clone()));
                self.signed_part = Some(Err(e.clone()));
                Err(e)
            }
        }
    }

    /// What uapi16_manifest_writer_add_signature() does.
    fn add_signature(&mut self, signature: &uapi16_signature_object) -> Result<(), uapi16_error> {
        self.process.check()?;
        signature.process.check()?;
        self.writer()?.add_signature(&signature.signature)
    }

    /// What uapi16_manifest_writer_finish() does. The writer is finished
    /// after that, also where it failed, and a finish that comes again
    /// returns what the first one came to, as does one after
    /// uapi16_manifest_writer_finish_signed_part() that failed. Where the
    /// manifest goes to a new file, EEXIST says that its name is taken.
    fn finish(&mut self) -> Result<uapi16_manifest_report, uapi16_error> {
        self.process.check()?;
        let new_file = self.directory.is_some();
        let report = self.writer.finish(|writer| {
            writer.finish().map_err(|e| {
                let e = uapi16_error::from(e);
                if new_file {
                    e.of_new_file()
                } else {
                    e
                }
            })
        })?;
        Ok(uapi16_manifest_report { report })
    }
}

impl Drop for uapi16_manifest_writer {
    /// A writer that is freed in the process that made it is dropped as
    /// any writer. In another one, the child of a fork(), nothing of it is
    /// removed: a file that has a name until it is complete is the
    /// parent's, which has the writer still.
    fn drop(&mut self) {
        let Finishing::Open(writer) = mem::replace(&mut self.writer, Finishing::Ended) else {
            return;
        };
        if !self.process.is(Process::current()) {
            writer.abandon();
        }
    }
}

/// What a manifest lists, counted per file object: a file with three names
/// counts three times. Made by uapi16_manifest_writer_finish_signed_part() and
/// uapi16_manifest_writer_finish(), and freed by
/// uapi16_manifest_report_free().
#[derive(Debug)]
struct uapi16_manifest_report {
    report: ManifestReport,
}

impl Object for uapi16_manifest_report {}

/// A signature object: a signature over the manifest up to the first
/// signature object. Made by uapi16_signature_object_new() and by
/// uapi16_reader_next_signature(), and freed by
/// uapi16_signature_object_free().
///
/// A manifest can carry several. The library reads and writes them, and
/// neither makes nor verifies a signature: that takes an OpenPGP or an X.509
/// implementation.
#[derive(Debug)]
struct uapi16_signature_object {
    signature: SignatureObject,
    /// The mechanism as C takes it, from when a caller first asks for it.
    mechanism: OnceBox<Option<CString>>,
    process: Process,
}

impl Object for uapi16_signature_object {}

impl uapi16_signature_object {
    /// The object of this process for the signature object `signature`.
    fn of(signature: SignatureObject) -> uapi16_signature_object {
        uapi16_signature_object {
            signature,
            mechanism: OnceBox::new(),
            process: Process::current(),
        }
    }

    /// What uapi16_signature_object_new() does.
    fn new(mechanism: Text<'_>) -> Result<uapi16_signature_object, uapi16_error> {
        let mechanism = mechanism.get()?.to_str().map_err(|_| uapi16_error::misuse())?;
        Ok(uapi16_signature_object::of(SignatureObject::new(mechanism)))
    }

    /// What uapi16_signature_object_mechanism() stores.
    fn mechanism(&self) -> Result<*const c_char, uapi16_error> {
        Texts::stored(&self.mechanism, Some(self.signature()?.mechanism()))
    }

    /// The signature object, to change it, in the process that made the
    /// object.
    fn signature_mut(&mut self) -> Result<&mut SignatureObject, uapi16_error> {
        self.process.check()?;
        Ok(&mut self.signature)
    }

    /// The signature object, in the process that made the object.
    fn signature(&self) -> Result<&SignatureObject, uapi16_error> {
        self.process.check()?;
        Ok(&self.signature)
    }
}

/// Reads a manifest record by record, and checks it. Made by
/// uapi16_reader_open(), uapi16_reader_open_memory() and
/// uapi16_reader_new(), and freed by uapi16_reader_free().
///
/// The reader checks every object against the rules of the specification,
/// and where it comes: right after the object of its directory, and in the
/// order the manifest declares. It keeps one record and a buffer of 64 KiB
/// in memory, whatever the size of the manifest, with the name of the last
/// file object and the windows of validity of the directories that object
/// is in: of each one with a window of its own or that is revoked, the
/// window and the length of its name, see
/// uapi16_file_object_check_validity(). It reads its descriptor once, so a
/// manifest can come through a pipe. A reader of memory reads the bytes it
/// borrows the same way, into that buffer a piece at a time, and never
/// keeps a copy of all of them. A fed reader has no buffer: it takes what
/// its caller feeds it up to the end of the record it reads, see
/// uapi16_reader_feed().
///
/// Making a reader reads nothing. uapi16_reader_next() reads, and says what
/// it read with a uapi16_read_t: UAPI16_READ_ROOT first, once it has read
/// the root, then the file objects. It returns UAPI16_READ_END once it has
/// read and checked the trailer: then the manifest is complete. Where
/// signature objects follow the file objects, it returns
/// UAPI16_READ_SIGNATURES_BEGIN first. A caller that wants them reads them
/// with uapi16_reader_next_signature() then. A caller that does not goes on
/// with uapi16_reader_next(), which passes over them. The signature objects
/// are checked and not verified.
///
/// The reader hands the signed part of the manifest to the callback of its
/// caller as it reads it, see uapi16_reader_open().
///
/// Once one of the two failed to read an object, every later call of them
/// fails with UAPI16_ERROR_ENDED. EAGAIN of a descriptor that does not
/// block, and of a fed reader that needs to be fed, is the exception: the
/// reader lost nothing, also of the root, and reads on with the next call.
#[derive(Debug)]
struct uapi16_reader {
    /// The reader, of what the reader was opened on, with the callback of
    /// the caller as its tee.
    reader: Reader<Input, SignedPartFn>,
    /// The root of the manifest as the file object that
    /// uapi16_reader_root() hands out, once uapi16_reader_next() read it,
    /// which `has_root` says. It is a field of its own, so that the pointer
    /// to it comes from the reader as it is, see uapi16_reader_root().
    root: uapi16_file_object,
    has_root: bool,
    stage: Stage,
    process: Process,
}

/// What a reader of the C API reads its manifest from.
#[derive(Debug)]
enum Input {
    /// The descriptor that the caller lent to uapi16_reader_open().
    Lent(Lent<File>),
    /// The bytes that the caller lent to uapi16_reader_open_memory().
    Memory(LentBytes),
    /// The bytes the caller feeds a reader of uapi16_reader_new() with,
    /// which go to the decoder past the input.
    Fed(Fed),
}

impl Read for Input {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Input::Lent(file) => file.read(buf),
            Input::Memory(bytes) => bytes.read(buf),
            Input::Fed(fed) => fed.read(buf),
        }
    }
}

/// How far a reader of the C API has got in its manifest.
#[derive(Debug)]
enum Stage {
    /// The root comes.
    Root,
    /// File objects come.
    Files,
    /// The file objects are done and signature objects come. The first of
    /// them was read to find that out, and waits here until a caller takes
    /// it or passes over it.
    Signatures(Option<SignatureObject>),
    /// The trailer was read, so the manifest is complete.
    End,
    /// A call failed to read an object. The reader takes nothing more.
    Failed,
}

impl Object for uapi16_reader {}

impl uapi16_reader {
    /// What uapi16_reader_open() does. The reader has `fd` on loan, and
    /// reads the manifest from it. It hands the signed part to `callback`.
    ///
    /// # Safety
    ///
    /// `fd` stays open until the reader this returns is dropped.
    unsafe fn open(fd: Descriptor<'_>, callback: SignedPartFn) -> Result<uapi16_reader, uapi16_error> {
        // SAFETY: the reader keeps the `Lent` until it is dropped, and the
        // descriptor stays open for that long, as the caller says.
        let file = unsafe { fd.lend::<File>() }?;
        Ok(uapi16_reader::of(Input::Lent(file), callback))
    }

    /// What uapi16_reader_open_memory() does. The reader reads `bytes` as
    /// it reads a file, through its buffer a piece at a time, and never
    /// keeps a copy of all of them. It hands the signed part to `callback`
    /// from that buffer.
    ///
    /// # Safety
    ///
    /// The bytes stay where they are and as they are until the reader this
    /// returns is dropped.
    unsafe fn open_memory(bytes: &[u8], callback: SignedPartFn) -> uapi16_reader {
        // SAFETY: the reader keeps them until it is dropped, and they stay
        // where they are and as they are for that long, as the caller says.
        uapi16_reader::of(Input::Memory(unsafe { LentBytes::new(bytes) }), callback)
    }

    /// What uapi16_reader_new() does: a reader that its caller feeds.
    fn new(callback: SignedPartFn) -> uapi16_reader {
        uapi16_reader::of(Input::Fed(Fed::default()), callback)
    }

    /// What uapi16_reader_feed() does: the number of the bytes it took, or
    /// a negative errno. It takes no error object, as it parses nothing.
    fn feed(&mut self, bytes: &[u8]) -> Result<usize, uapi16_error> {
        self.process.check()?;
        let fed = match self.reader.get_ref() {
            Input::Fed(fed) => fed,
            Input::Lent(_) | Input::Memory(_) => return Err(uapi16_error::misuse()),
        };
        if fed.has_ended() {
            return Err(uapi16_error::misuse());
        }
        if matches!(self.stage, Stage::Failed) {
            return Err(uapi16_error::ended());
        }
        Ok(self.reader.feed_input(bytes))
    }

    /// What uapi16_reader_feed_end() does.
    fn feed_end(&mut self) -> Result<(), uapi16_error> {
        self.process.check()?;
        match self.reader.get_mut() {
            Input::Fed(fed) => fed.end(),
            Input::Lent(_) | Input::Memory(_) => return Err(uapi16_error::misuse()),
        }
        Ok(())
    }

    /// The reader of the manifest that `input` has, which hands its signed
    /// part to `callback`. It reads nothing yet.
    fn of(input: Input, callback: SignedPartFn) -> uapi16_reader {
        // A fed reader has what it reads fed to it, and needs no buffer.
        let reader = match input {
            Input::Fed(_) => Reader::unbuffered(input, callback),
            Input::Lent(_) | Input::Memory(_) => Reader::open_with_tee(input, callback),
        };
        uapi16_reader {
            reader,
            root: uapi16_file_object::of_root(&RootObject::default()),
            has_root: false,
            stage: Stage::Root,
            process: Process::current(),
        }
    }

    /// Reads the next object of the manifest, or None once its trailer was
    /// read. An error ends the reader where it ended the reader of the
    /// crate, which says so. The one that does not is that of a descriptor
    /// that does not block and has nothing right now: the reader lost
    /// nothing then, and reads on with the next call.
    fn pull(&mut self) -> Result<Option<ReadObject>, Unread> {
        match self.reader.next() {
            Some(Ok(object)) => Ok(Some(object)),
            None => {
                self.stage = Stage::End;
                Ok(None)
            }
            Some(Err(_)) if !self.reader.has_failed() => Err(Unread::Again),
            Some(Err(e)) => {
                self.stage = Stage::Failed;
                Err(Unread::Failed(e.into()))
            }
        }
    }

    /// What uapi16_reader_next() does: what the call returns. A file
    /// object goes to `kept`, which stays as it is where the call returns
    /// anything but UAPI16_READ_FILE: the root as well, which
    /// uapi16_reader_root() hands out. An object of the caller that the
    /// call is to fill is one of this process, as every object a call is
    /// given.
    fn next(&mut self, kept: Refill<'_, uapi16_file_object>) -> Result<uapi16_read_t, Unread> {
        self.process.check()?;
        kept.object().map_or(Ok(()), |object| object.process.check())?;
        loop {
            match self.stage {
                Stage::Failed => return Err(uapi16_error::ended().into()),
                Stage::End => return Ok(uapi16_read_t::UAPI16_READ_END),
                // An error of the record of the root is about the root.
                Stage::Root => match self.pull().map_err(Unread::of_root_record)? {
                    Some(ReadObject::Root(root)) => {
                        self.root = uapi16_file_object::of_root(&root);
                        self.has_root = true;
                        self.stage = Stage::Files;
                        return Ok(uapi16_read_t::UAPI16_READ_ROOT);
                    }
                    other => unreachable!("a reader returns the root first, not {:?}", other),
                },
                Stage::Files => match self.pull()? {
                    Some(ReadObject::File(object)) => {
                        kept.store(uapi16_file_object::of_file(*object));
                        return Ok(uapi16_read_t::UAPI16_READ_FILE);
                    }
                    Some(ReadObject::Signature(signature)) => {
                        self.stage = Stage::Signatures(Some(signature));
                        return Ok(uapi16_read_t::UAPI16_READ_SIGNATURES_BEGIN);
                    }
                    Some(other) => unreachable!("a reader returns the root once, not {:?}", other),
                    None => {}
                },
                // The signature objects are passed over. The reader checks
                // each of them all the same, and that no file object comes
                // after them.
                Stage::Signatures(_) => {
                    self.stage = Stage::Signatures(None);
                    self.pull()?;
                }
            }
        }
    }

    /// What uapi16_reader_next_signature() does: what the call returns. A
    /// signature object goes to `kept`, as a file object of
    /// uapi16_reader_next() does. It is not a valid call while file objects
    /// come. At the end of a manifest it says so, also for a manifest that
    /// has no signature objects.
    fn next_signature(&mut self, kept: Refill<'_, uapi16_signature_object>) -> Result<uapi16_read_t, Unread> {
        self.process.check()?;
        kept.object().map_or(Ok(()), |signature| signature.process.check())?;
        loop {
            let signature = match &mut self.stage {
                Stage::Failed => return Err(uapi16_error::ended().into()),
                Stage::End => return Ok(uapi16_read_t::UAPI16_READ_END),
                Stage::Root | Stage::Files => return Err(uapi16_error::misuse().into()),
                Stage::Signatures(waiting) => waiting.take(),
            };
            let signature = match signature {
                Some(signature) => Some(signature),
                None => match self.pull()? {
                    Some(ReadObject::Signature(signature)) => Some(signature),
                    // The reader refuses a file object after a signature
                    // object, and returns the root once, so neither comes
                    // here.
                    Some(_) | None => None,
                },
            };
            if let Some(signature) = signature {
                kept.store(uapi16_signature_object::of(signature));
                return Ok(uapi16_read_t::UAPI16_READ_SIGNATURE);
            }
        }
    }
}

/// Why a read of a reader of the C API returned no object.
#[derive(Debug)]
enum Unread {
    /// The input has nothing right now, a descriptor that does not block.
    /// The reader lost nothing, and reads on with the next call. That is
    /// -EAGAIN, without an error object: an event loop gets it once a
    /// record, so a loop that passes the same error pointer every time
    /// works, without one to free each time.
    Again,
    /// What went wrong.
    Failed(uapi16_error),
}

impl Unread {
    /// The same, about the record of the root, see
    /// [`uapi16_error::of_root_record`].
    fn of_root_record(self) -> Unread {
        match self {
            Unread::Failed(error) => Unread::Failed(error.of_root_record()),
            Unread::Again => Unread::Again,
        }
    }
}

impl From<uapi16_error> for Unread {
    fn from(error: uapi16_error) -> Unread {
        Unread::Failed(error)
    }
}

/// Writes a manifest record by record, for a caller that has its file
/// objects in the order of the manifest already: every directory before
/// what is in it, and the names of a directory in the order of their bytes.
/// Made by uapi16_writer_begin(), or by uapi16_writer_begin_signatures()
/// behind a signed part that the caller wrote, and freed by
/// uapi16_writer_free().
///
/// With a root whose order is UAPI16_ORDER_NONE the manifest declares no
/// order, and the file objects are written in the order of the caller. Each
/// still comes right after the object of its directory.
///
/// Every call writes its record before it returns, and nothing is kept on
/// disk. A manifest without its trailer is one a reader takes as
/// incomplete, so a writer that is freed before it finished leaves nothing
/// that passes for a manifest. A write that fails ends the writer, and so
/// does a callback that fails to take what the writer wrote.
#[derive(Debug)]
struct uapi16_writer {
    /// The writer, of the descriptor the caller lent to
    /// uapi16_writer_begin(), with the callback of the caller as its tee,
    /// until uapi16_writer_finish() takes it, and what that came to after
    /// that.
    writer: Finishing<Writer<Lent<File>, SignedPartFn>, ()>,
    process: Process,
}

impl Object for uapi16_writer {}

impl uapi16_writer {
    /// What uapi16_writer_begin() does. The root says what the root
    /// directory and its file system are like, what the manifest records
    /// and in which order. No root is a new one, which declares the code
    /// point order. The writer has `fd` on loan, and writes the manifest to
    /// it. It hands the signed part to `callback`.
    ///
    /// # Safety
    ///
    /// `fd` stays open until the writer this returns is dropped.
    unsafe fn begin(
        fd: Descriptor<'_>,
        root: Option<&uapi16_file_object>,
        callback: SignedPartFn,
    ) -> Result<uapi16_writer, uapi16_error> {
        if root.is_some_and(|root| !root.is_root()) {
            return Err(uapi16_error::misuse());
        }
        // SAFETY: the writer keeps the `Lent` until it is dropped, and the
        // descriptor stays open for that long, as the caller says.
        let out = unsafe { fd.lend::<File>() }?;
        root.map_or(Ok(()), |root| root.process.check())?;
        // A root that is refused here would have been the first record, as
        // one that the writer refuses.
        let root = root.map_or_else(|| Ok(RootObject::default()), uapi16_file_object::to_root);
        let root = root.map_err(|e| e.in_record(ROOT_RECORD))?;
        let writer = Writer::begin_with_tee(out, &root, callback).map_err(|e| uapi16_error::from(e).of_root())?;
        Ok(uapi16_writer {
            writer: Finishing::Open(writer),
            process: Process::current(),
        })
    }

    /// What uapi16_writer_begin_signatures() does: a writer behind the
    /// signed part that the caller wrote to `fd`, which it has on loan.
    /// There is no callback: the writer writes nothing of the signed part.
    ///
    /// # Safety
    ///
    /// `fd` stays open until the writer this returns is dropped.
    unsafe fn begin_signatures(fd: Descriptor<'_>) -> Result<uapi16_writer, uapi16_error> {
        // SAFETY: the writer keeps the `Lent` until it is dropped, and the
        // descriptor stays open for that long, as the caller says.
        let out = unsafe { fd.lend::<File>() }?;
        let callback = SignedPartFn::none();
        Ok(uapi16_writer {
            writer: Finishing::Open(Writer::behind_signed_part(out, callback)),
            process: Process::current(),
        })
    }

    /// The writer, unless it is finished: one that is takes nothing more.
    fn writer(&mut self) -> Result<&mut Writer<Lent<File>, SignedPartFn>, uapi16_error> {
        self.writer.working()
    }

    /// What uapi16_writer_write_file() does. The object is one of this process
    /// as well, as every object a call is given. An object that is refused
    /// here is refused as the record it would have been, as one that the
    /// writer refuses.
    fn write_file(&mut self, object: &uapi16_file_object) -> Result<(), uapi16_error> {
        self.process.check()?;
        object.process.check()?;
        let writer = self.writer()?;
        let file = object.as_file(writer.next_record_number())?;
        let written = writer.write_file(file);
        let ended = writer.has_failed();
        self.written(written, ended)
    }

    /// What uapi16_writer_write_signature() does.
    fn write_signature(&mut self, signature: &uapi16_signature_object) -> Result<(), uapi16_error> {
        self.process.check()?;
        signature.process.check()?;
        let writer = self.writer()?;
        let written = writer.write_signature(&signature.signature);
        let ended = writer.has_failed();
        self.written(written, ended)
    }

    /// What a write of a record came to, where `ended` says whether it ended
    /// the writer of the crate. A write that failed ends it, and so does a
    /// callback that failed to take the record: it takes nothing more, as
    /// after uapi16_writer_finish(). The writer has counted the record as
    /// written before its bytes went out, so what was written lacks the
    /// record, or has a part of it, and whatever came after that would pass
    /// for a manifest that has it. A record that the writer refuses is no
    /// write, and leaves the writer as it was.
    fn written(&mut self, written: Result<(), Error>, ended: bool) -> Result<(), uapi16_error> {
        if ended {
            self.writer = Finishing::Ended;
        }
        Ok(written?)
    }

    /// What uapi16_writer_finish() does. The writer is finished after
    /// that, also where it failed. The descriptor of the caller is done
    /// with here, and is left open. A finish that comes again writes
    /// nothing and returns what the first one came to. A writer that a
    /// write ended was never finished, and takes nothing more.
    fn finish(&mut self) -> Result<(), uapi16_error> {
        self.process.check()?;
        self.writer.finish(|writer| {
            writer.finish()?;
            Ok(())
        })
    }
}

/// Makes options for a manifest writer with the default features and no
/// syncing, and stores them in `ret_options`. The default features are those
/// of a manifest that lists none: UAPI16_FEATURE_MODE, UAPI16_FEATURE_UID,
/// UAPI16_FEATURE_GID, UAPI16_FEATURE_SIZE, UAPI16_FEATURE_SHA256,
/// UAPI16_FEATURE_SYMLINK, UAPI16_FEATURE_DEVICE and
/// UAPI16_FEATURE_HARDLINK. They are freed with
/// uapi16_manifest_options_free().
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_manifest_options_new(ret_options: *mut *mut uapi16_manifest_options) -> c_int {
    let made = if ret_options.is_null() {
        Err(uapi16_error::misuse())
    } else {
        Ok(uapi16_manifest_options::new())
    };
    // SAFETY: by the rules of the caller `ret_options` is NULL or valid for
    // the write of a pointer.
    unsafe { uapi16_manifest_options::returned(made, ret_options, ErrorPlace::NONE) }
}

/// Sets the features to record to the `n_features` at `features`, and no
/// others. NULL or a count of 0 is none: the manifest records no features
/// then. A feature that comes twice is recorded once. UAPI16_FEATURE_NONE and
/// a number above INT_MAX are no feature at all, and fail with -EINVAL,
/// wherever they are in the list. If the list has neither, a feature that
/// this library doesn't have fails with -EOPNOTSUPP, as one of a later
/// library. A call that fails changes nothing. The entry it refused is the
/// first one that is UAPI16_FEATURE_NONE or above INT_MAX for -EINVAL, and
/// for -EOPNOTSUPP the first one that uapi16_feature_name() returns NULL
/// for. The features of partitions are taken here, and refused when a
/// manifest writer is made.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_manifest_options_set_features(
    options: *mut uapi16_manifest_options,
    features: *const FeatureNumber,
    n_features: usize,
) -> c_int {
    // SAFETY: by the rules of the caller `features` is NULL, or aligned and
    // valid for the read of `n_features` features, which do not change
    // during the call.
    let features = unsafe { FeatureList::new(features, n_features) };
    // SAFETY: by the rules of the caller `options` is NULL or options that
    // nothing else uses during the call.
    let options = unsafe { options.as_mut() };
    let set = options
        .ok_or_else(uapi16_error::misuse)
        .and_then(|options| options.set_features(features.features()?));
    ErrorPlace::NONE.returned(set)
}

/// Adds the feature `feature` to the features to record, the default ones
/// of new options or those of uapi16_manifest_options_set_features(). It
/// fails for a number that is no feature as that call does.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_manifest_options_add_feature(
    options: *mut uapi16_manifest_options,
    feature: FeatureNumber,
) -> c_int {
    // SAFETY: by the rules of the caller `options` is NULL or options that
    // nothing else uses during the call.
    let options = unsafe { options.as_mut() };
    let added = options
        .ok_or_else(uapi16_error::misuse)
        .and_then(|options| options.add_feature(feature));
    ErrorPlace::NONE.returned(added)
}

/// Takes the feature `feature` out of the features to record. A feature
/// that this library doesn't have is not recorded anyway, and changes
/// nothing. UAPI16_FEATURE_NONE and a number above INT_MAX fail with
/// -EINVAL.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_manifest_options_remove_feature(
    options: *mut uapi16_manifest_options,
    feature: FeatureNumber,
) -> c_int {
    // SAFETY: by the rules of the caller `options` is NULL or options that
    // nothing else uses during the call.
    let options = unsafe { options.as_mut() };
    let removed = options
        .ok_or_else(uapi16_error::misuse)
        .and_then(|options| options.remove_feature(feature));
    ErrorPlace::NONE.returned(removed)
}

/// Sets whether the new file of uapi16_manifest_writer_create_at() is
/// written to disk before uapi16_manifest_writer_finish() returns, so that
/// a crash after that does not lose it. It is off unless set.
///
/// The file is synced before it gets its name, so that the name never
/// leads to a manifest that is not all on disk, and once more after it got
/// it, with the directory it is in, so that the name is on disk as well.
/// Nothing else is synced: uapi16_manifest_writer_open() writes to a
/// descriptor of the caller, which the caller syncs.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_manifest_options_set_sync(options: *mut uapi16_manifest_options, sync: bool) -> c_int {
    // SAFETY: by the rules of the caller `options` is NULL or options that
    // nothing else uses during the call.
    let options = unsafe { options.as_mut() };
    let set = match options {
        Some(options) => options.set_sync(sync),
        None => Err(uapi16_error::misuse()),
    };
    ErrorPlace::NONE.returned(set)
}

/// Frees options. NULL is fine. Returns NULL, so that
/// `options = uapi16_manifest_options_free(options);` clears the pointer. A
/// writer that was made with them does not need them any more.
#[no_mangle]
unsafe extern "C" fn uapi16_manifest_options_free(
    options: *mut uapi16_manifest_options,
) -> *mut uapi16_manifest_options {
    // SAFETY: by the rules of the caller `options` is NULL or options that
    // were not freed, and nothing uses them after this call.
    unsafe { uapi16_manifest_options::free(options) }
}

/// Makes a writer for a new manifest file `name` in the directory
/// `dir_fd`, and stores it in `ret_writer`. The file appears when
/// uapi16_manifest_writer_finish() gives it its name, with the whole
/// manifest in it. Until then nothing has the name, and a writer that is
/// freed instead leaves nothing behind. The file holds the signed part from
/// uapi16_manifest_writer_finish_signed_part() on, see there.
///
/// The writer borrows `dir_fd` until it is freed: the caller keeps it open
/// until then, and closes it itself.
///
/// `name` is a path, and is taken as the bytes it is, which need not be
/// UTF-8. One with more than one component names a file in a directory
/// below `dir_fd`. The components on the way are opened one at a time,
/// each without following a symbolic link, and the file goes into the
/// directory its last component is in. A symbolic link on the way fails
/// with -ELOOP, and anything else on the way that is no directory with
/// -ENOTDIR. A name that names no file below `dir_fd` fails with -EINVAL
/// before anything is looked up: one that is empty or that ends in a
/// slash, "." or "..", an absolute one, and one with "." or ".." on the
/// way. For a file in a directory that is not below `dir_fd`, open that
/// directory and pass it as `dir_fd`.
///
/// This never replaces a file: where something has the name already, it
/// fails with UAPI16_ERROR_EXISTS. The name is checked again when the file
/// gets it. To write over a file, open it and use
/// uapi16_manifest_writer_open().
///
/// On FAT the new file gets the mode the mount gives every file, and it
/// can't be larger than 4 GiB, so a manifest there holds about 2e7 file
/// objects at most: uapi16_manifest_writer_finish() fails with EFBIG for
/// more. A tree with more than about 9e6 files that have several names
/// fails with EFBIG already while it is added.
///
/// The manifest of a large tree takes room on disk while it is built, in
/// the directory the file goes to. On a file system without O_TMPFILE, such
/// as FAT, the new file is in that directory under a temporary name until
/// uapi16_manifest_writer_finish().
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_manifest_writer_create_at(
    options: *const uapi16_manifest_options,
    dir_fd: c_int,
    name: *const c_char,
    ret_writer: *mut *mut uapi16_manifest_writer,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses during the
    // call.
    let reterr_error = unsafe { ErrorPlace::new(reterr_error) };
    // SAFETY: by the rules of the caller `options` is NULL or options that
    // nothing changes during the call.
    let options = unsafe { options.as_ref() };
    // SAFETY: by the rules of the caller `dir_fd` is open during the call
    // unless it is negative.
    let dir = unsafe { Descriptor::new(dir_fd) };
    // SAFETY: by the rules of the caller `name` is NULL or a string that
    // does not change during the call.
    let name = unsafe { Text::new(name) };
    // A writer that nobody takes would be dropped, so no place for it is
    // no call. Neither is a place for the error that holds something.
    let made = match options {
        // SAFETY: by the rules of the caller `dir_fd` stays open until the
        // writer is freed, which is when it is dropped.
        Some(options) if !ret_writer.is_null() && reterr_error.is_clear() => unsafe { options.create_at(dir, name) },
        _ => Err(uapi16_error::misuse()),
    };
    // SAFETY: by the rules of the caller `ret_writer` is NULL or valid for the
    // write of a pointer.
    unsafe { uapi16_manifest_writer::returned(made, ret_writer, reterr_error) }
}

/// Makes a writer for a manifest that is written to the descriptor `fd`, and
/// stores it in `ret_writer`. Nothing is written before
/// uapi16_manifest_writer_finish(), or before
/// uapi16_manifest_writer_finish_signed_part(), which writes the signed part,
/// and what that wrote stays on `fd` whatever comes after. The manifest is
/// complete once uapi16_manifest_writer_finish() returns 0. The writer borrows
/// `fd` until it is freed: the caller keeps it open until then, and closes it
/// itself.
///
/// The manifest of a large tree takes room on disk while it is built, in
/// the directory TMPDIR names, or in /var/tmp where it names none. Where it
/// is on FAT, which can't hold a file of more than 4 GiB, a manifest of
/// more than about 3e7 file objects fails with EFBIG, and a tree with
/// more than about 9e6 files that have several names fails with EFBIG
/// already while it is added. A TMPDIR that is set is used as it is. It has
/// to be a directory the caller trusts, since whoever controls it can
/// change the manifest.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_manifest_writer_open(
    options: *const uapi16_manifest_options,
    fd: c_int,
    ret_writer: *mut *mut uapi16_manifest_writer,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses during the
    // call.
    let reterr_error = unsafe { ErrorPlace::new(reterr_error) };
    // SAFETY: by the rules of the caller `options` is NULL or options that
    // nothing changes during the call.
    let options = unsafe { options.as_ref() };
    // SAFETY: by the rules of the caller `fd` is open during the call
    // unless it is negative.
    let fd = unsafe { Descriptor::new(fd) };
    // A writer that nobody takes would be dropped, so no place for it is
    // no call. Neither is a place for the error that holds something.
    let made = match options {
        // SAFETY: by the rules of the caller `fd` stays open until the
        // writer is freed, which is when it is dropped.
        Some(options) if !ret_writer.is_null() && reterr_error.is_clear() => unsafe { options.open(fd) },
        _ => Err(uapi16_error::misuse()),
    };
    // SAFETY: by the rules of the caller `ret_writer` is NULL or valid for the
    // write of a pointer.
    unsafe { uapi16_manifest_writer::returned(made, ret_writer, reterr_error) }
}

/// Adds the file object `object`. It is checked as a writer of records checks
/// a file object, but for where it comes, which
/// uapi16_manifest_writer_finish() checks. An object that is refused is not
/// added, and the writer is as it was. The writer keeps a copy: the caller
/// can change the object, add it again under another name, or free it.
///
/// The objects can come in any order. The object with the empty name is the
/// root, and says what the root directory and its file system are like, and
/// when the manifest may be used: the window of the root is that of the
/// whole manifest. The manifest records the features of the options and
/// declares the code point order, whatever order the root declares. A root
/// with other features than those of the options or the default ones, which
/// a root that lists none has, is refused with UAPI16_ERROR_MANIFEST, and so
/// is one with a GPT disk UUID, as a tree has none: uapi16_writer_begin()
/// writes one. So the root of a reader goes in as it is where the options
/// record its features. The first object of a directory says what the
/// directory is like, but for its window, which comes from the object that
/// has one: the walk of uapi16_manifest_writer_add_tree() reads none, so a
/// root or a directory with a window that is added after the walk keeps
/// what the walk read of it. Two equal objects of one name are listed once,
/// and two that differ and are not both directories are
/// UAPI16_ERROR_DUPLICATE, from uapi16_manifest_writer_finish(), as are two
/// objects of a directory with different windows.
///
/// Objects with the same token are names of one file, and say the same
/// about it. One that does not fails the add with
/// UAPI16_ERROR_HARDLINK_MISMATCH, and uapi16_error_hardlink_path() names the
/// first of them.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_manifest_writer_add_object(
    writer: *mut uapi16_manifest_writer,
    object: *const uapi16_file_object,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorPlace::new(reterr_error) };
    // SAFETY: by the rules of the caller `writer` is NULL or an object that
    // nothing else uses during the call, and `object` is NULL or an object
    // that nothing changes during it.
    let (writer, object) = unsafe { (writer.as_mut(), object.as_ref()) };
    let added = match (writer, object) {
        (Some(writer), Some(object)) if reterr_error.is_clear() => writer.add_object(object),
        _ => Err(uapi16_error::misuse()),
    };
    reterr_error.returned(added)
}

/// Walks the directory `top_fd` and everything below it as the root, and
/// adds what it finds. `flags` is a set of uapi16_add_flag_t, and a bit that
/// is no flag of this library fails with -EOPNOTSUPP, as a flag of a later
/// one, after a `top_fd` that is negative fails with -EBADF.
/// uapi16_manifest_writer_add_object() may come before and after, and a
/// writer takes one walk: a second one fails with -EINVAL, as does one after
/// uapi16_manifest_writer_finish_signed_part(). The writer reads `top_fd`
/// during the call only.
///
/// Symbolic links are recorded and never followed. Mount points are not
/// crossed unless UAPI16_ADD_CROSS_MOUNTS is given: one that is a
/// directory is written as an empty directory. The walk mounts nothing: an
/// automount point that nothing is mounted on yet is written as an empty
/// directory with its own attributes, with any flags. There is one known
/// limit. The walk looks at a directory before it opens it, and a
/// directory that becomes an automount point in between has its file
/// system mounted by that open. The walk fails with UAPI16_ERROR_CHANGED
/// then. That takes someone who can mount in the mount namespace of the
/// caller, or an automount unit that is started at that moment.
///
/// A file that changes while it is read fails with UAPI16_ERROR_CHANGED,
/// where its size, its times or its number of links show the change.
///
/// Where the features record UAPI16_FEATURE_FLAG_HIDDEN,
/// UAPI16_FEATURE_FLAG_SYSTEM or UAPI16_FEATURE_FLAG_ARCHIVE, a tree on a
/// file system without DOS attributes fails before anything is read, unless
/// `flags` has UAPI16_ADD_ONLY_AVAILABLE_FEATURES, which drops them.
///
/// A regular file whose data is hashed, or that is opened for its inode
/// flags or its DOS attributes, is opened again through its handle: with
/// O_EMPTYPATH where the kernel has it, and through the link /proc has for
/// the handle where it does not, which has to lead to the file. Without
/// either, the walk fails at the file with UAPI16_ERROR_IO and ENOSYS. A
/// directory is opened by its name, and `top_fd` as "." in itself, which
/// takes no /proc.
///
/// The data of a regular file of more than 1 TiB is not hashed. Where the
/// manifest records hashes, or hard links and the file has more than one
/// name, the walk fails at such a file with UAPI16_ERROR_IO and EFBIG,
/// before anything is read of it.
///
/// A walk of the directory the new file of uapi16_manifest_writer_create_at()
/// is in passes over what the manifest keeps there, and over the new file
/// under its temporary name. On a file system without O_TMPFILE, such as
/// FAT, a manifest that is created inside the tree it describes can make the
/// walk of a large tree fail with UAPI16_ERROR_CHANGED, since the room it
/// takes changes its own directory while the walk reads it.
///
/// A `top_fd` that is not a directory fails with UAPI16_ERROR_NOT_DIRECTORY
/// before the walk, as does one whose status can't be read, and the writer
/// is as it was: nothing was walked. A walk that fails ends the writer, the
/// one add that does not leave it as it was: a walk can't be undone. It gives
/// back the scratch files of what it kept of the tree, which empties them, and
/// gives up the new file of uapi16_manifest_writer_create_at(), at once, so
/// that nothing of a manifest of half a tree is written or signed. Every later
/// call but uapi16_manifest_writer_free() fails with UAPI16_ERROR_ENDED,
/// uapi16_manifest_writer_finish() included.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_manifest_writer_add_tree(
    writer: *mut uapi16_manifest_writer,
    top_fd: c_int,
    flags: uapi16_add_flags_t,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorPlace::new(reterr_error) };
    // SAFETY: by the rules of the caller `writer` is NULL or an object that
    // nothing else uses during the call.
    let writer = unsafe { writer.as_mut() };
    // SAFETY: by the rules of the caller `top_fd` is open during the call
    // unless it is negative.
    let top = unsafe { Descriptor::new(top_fd) };
    let added = match writer {
        Some(writer) if reterr_error.is_clear() => writer.add_tree(top, flags),
        _ => Err(uapi16_error::misuse()),
    };
    reterr_error.returned(added)
}

/// Writes the signed part of the manifest, the root and the file objects,
/// after the checks of uapi16_manifest_writer_finish(), and stores a report
/// of what the manifest lists in `ret_report`, unless that is NULL. A caller
/// can refuse an incomplete manifest by its counts before it signs it, such
/// as one that uapi16_manifest_report_entries_omitted() says a graceful
/// walk left something out of. The report is the one
/// uapi16_manifest_writer_finish() gives.
///
/// Unless `fn` is NULL, the writer hands the signed part to `fn` with
/// `userdata` as it writes it: in order, each byte once, in pieces that are
/// never empty and never larger than UAPI16_RECORD_SIZE_MAX. A signer takes
/// the digest of the signed part in `fn`, makes its signatures over it, and
/// adds their signature objects with uapi16_manifest_writer_add_signature().
/// uapi16_manifest_writer_finish() writes them and the trailer. `fn` runs
/// inside this call only, and returns and fails as uapi16_reader_open()
/// says: a negative errno fails this call with UAPI16_ERROR_CALLBACK. It
/// may use the library on other objects, but not on the writer, its free
/// function included, as the rules at the top say.
///
/// Adds fail with -EINVAL after this. A second call does nothing, never
/// calls `fn`, and returns what the first one returned: 0 with a report of
/// its own, or the error of the first one. A call that fails finishes the
/// writer: uapi16_manifest_writer_finish() returns its error too, and
/// anything else fails with UAPI16_ERROR_ENDED. It gives back the scratch
/// files, as a successful call does, and gives up the new file of
/// uapi16_manifest_writer_create_at().
///
/// The signed part is in the new file of uapi16_manifest_writer_create_at()
/// now, which still has no name until uapi16_manifest_writer_finish():
/// where the file system has O_TMPFILE, the file goes away if the process
/// dies in between. Where it has not, as on FAT, the file has a temporary
/// name until then, which stays behind if the process dies. The signer, and
/// any prompt for a PIN it shows, run in between. The signed part is on the
/// descriptor of uapi16_manifest_writer_open() now as well, and stays there
/// whatever comes after.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_manifest_writer_finish_signed_part(
    writer: *mut uapi16_manifest_writer,
    r#fn: uapi16_signed_part_fn_t,
    userdata: *mut c_void,
    ret_report: *mut *mut uapi16_manifest_report,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses during the
    // call.
    let reterr_error = unsafe { ErrorPlace::new(reterr_error) };
    // SAFETY: by the rules of the caller `writer` is NULL or a writer that
    // nothing else uses during the call.
    let writer = unsafe { writer.as_mut() };
    let ended = match writer {
        Some(writer) if reterr_error.is_clear() => {
            // SAFETY: by the rules of the caller `fn` is NULL or a callback
            // as uapi16_signed_part_fn_t says, which takes `userdata`
            // during the call.
            let callback = unsafe { SignedPartFn::new(r#fn, userdata) };
            writer.finish_signed_part(callback)
        }
        _ => Err(uapi16_error::misuse()),
    };
    // SAFETY: by the rules of the caller `ret_report` is NULL or valid for the
    // write of a pointer.
    unsafe { uapi16_manifest_report::returned(ended, ret_report, reterr_error) }
}

/// Adds the signature object `signature`, which
/// uapi16_manifest_writer_finish() writes behind the signed part. It is
/// encoded now, so one that makes a record too large fails here with
/// UAPI16_ERROR_TOO_LARGE, naming the record it would have been, and one that
/// is refused is not added. One that is the same as one added before is not
/// added again. The writer keeps a copy: the caller can change the signature
/// object, or free it. Fails with -EINVAL before
/// uapi16_manifest_writer_finish_signed_part().
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_manifest_writer_add_signature(
    writer: *mut uapi16_manifest_writer,
    signature: *const uapi16_signature_object,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorPlace::new(reterr_error) };
    // SAFETY: by the rules of the caller `writer` is NULL or an object that
    // nothing else uses during the call, and `signature` is NULL or an
    // object that nothing changes during it.
    let (writer, signature) = unsafe { (writer.as_mut(), signature.as_ref()) };
    let added = match (writer, signature) {
        (Some(writer), Some(signature)) if reterr_error.is_clear() => writer.add_signature(signature),
        _ => Err(uapi16_error::misuse()),
    };
    reterr_error.returned(added)
}

/// Writes the manifest, and stores a report of what it lists in `ret_report`,
/// unless that is NULL: the signed part, where
/// uapi16_manifest_writer_finish_signed_part() did not write it, then the
/// signature objects of uapi16_manifest_writer_add_signature() and the
/// trailer. With uapi16_manifest_writer_create_at() the file gets its name
/// now, unless something took the name since, which is
/// UAPI16_ERROR_EXISTS. Where something fails once the file has its name,
/// such as the sync of its directory, the file keeps the name, and the
/// call fails all the same.
///
/// What the adds left open fails here: two different files under one
/// name, a directory that was not added where the features need it, a file
/// that is not a directory and that files were added below, and a record
/// that is too large.
///
/// The writer is finished after this, whether it succeeded or failed. A
/// later finish writes nothing and returns what this one returned, with a
/// report of its own in `ret_report`. Every later add fails with
/// UAPI16_ERROR_ENDED, and uapi16_manifest_writer_free() frees it. After
/// uapi16_manifest_writer_finish_signed_part() that failed, this returns its
/// error, and after a walk that failed, UAPI16_ERROR_ENDED.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_manifest_writer_finish(
    writer: *mut uapi16_manifest_writer,
    ret_report: *mut *mut uapi16_manifest_report,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses during the
    // call.
    let reterr_error = unsafe { ErrorPlace::new(reterr_error) };
    // SAFETY: by the rules of the caller `writer` is NULL or a writer that
    // nothing else uses during the call.
    let writer = unsafe { writer.as_mut() };
    let finished = match writer {
        Some(writer) if reterr_error.is_clear() => writer.finish(),
        _ => Err(uapi16_error::misuse()),
    };
    // SAFETY: by the rules of the caller `ret_report` is NULL or valid for the
    // write of a pointer.
    unsafe { uapi16_manifest_report::returned(finished, ret_report, reterr_error) }
}

/// Frees a writer. One that was not finished writes nothing more and leaves
/// no file behind. What uapi16_manifest_writer_finish_signed_part() wrote to
/// the descriptor of uapi16_manifest_writer_open() stays there, and is no
/// manifest: it has no trailer. NULL is fine. Returns NULL. The descriptor
/// of the caller stays open.
#[no_mangle]
unsafe extern "C" fn uapi16_manifest_writer_free(writer: *mut uapi16_manifest_writer) -> *mut uapi16_manifest_writer {
    // SAFETY: by the rules of the caller `writer` is NULL or a writer that was
    // not freed, and nothing uses it after this call.
    unsafe { uapi16_manifest_writer::free(writer) }
}

/// Stores in `ret_files` how many regular files the manifest lists.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_manifest_report_files(report: *const uapi16_manifest_report, ret_files: *mut u64) -> c_int {
    // SAFETY: by the rules of the caller `report` is NULL or a report that was
    // not freed, and `ret_files` is NULL or valid for the write of what is
    // stored there.
    unsafe { uapi16_manifest_report::read(report, ret_files, |report| Ok(report.report.files())) }
}

/// Stores in `ret_directories` how many directories the manifest lists, the
/// root among them.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_manifest_report_directories(
    report: *const uapi16_manifest_report,
    ret_directories: *mut u64,
) -> c_int {
    // SAFETY: by the rules of the caller `report` is NULL or a report that was
    // not freed, and `ret_directories` is NULL or valid for the write of what
    // is stored there.
    unsafe { uapi16_manifest_report::read(report, ret_directories, |report| Ok(report.report.directories())) }
}

/// Stores in `ret_others` how many other files the manifest lists: symbolic
/// links, FIFOs, device nodes and sockets.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_manifest_report_others(
    report: *const uapi16_manifest_report,
    ret_others: *mut u64,
) -> c_int {
    // SAFETY: by the rules of the caller `report` is NULL or a report that was
    // not freed, and `ret_others` is NULL or valid for the write of what is
    // stored there.
    unsafe { uapi16_manifest_report::read(report, ret_others, |report| Ok(report.report.others())) }
}

/// Stores in `ret_bytes` the sizes of the regular files, added up. The data of
/// a file with more than one name counts for each.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_manifest_report_bytes(report: *const uapi16_manifest_report, ret_bytes: *mut u64) -> c_int {
    // SAFETY: by the rules of the caller `report` is NULL or a report that was
    // not freed, and `ret_bytes` is NULL or valid for the write of what is
    // stored there.
    unsafe { uapi16_manifest_report::read(report, ret_bytes, |report| Ok(report.report.bytes())) }
}

/// Stores in `ret_entries_omitted` how many files UAPI16_ADD_GRACEFUL left
/// out, a directory with everything below it as one: those a manifest can't
/// hold as they are, with a name or the name of an extended attribute it
/// can't hold, or automount points of which the open file is to be read,
/// those the walk may not open, list or read, and those whose extended
/// attributes, inode flags or DOS attributes it may not read where the
/// manifest records them.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_manifest_report_entries_omitted(
    report: *const uapi16_manifest_report,
    ret_entries_omitted: *mut u64,
) -> c_int {
    // SAFETY: by the rules of the caller `report` is NULL or a report that was
    // not freed, and `ret_entries_omitted` is NULL or valid for the write of
    // what is stored there.
    unsafe {
        uapi16_manifest_report::read(report, ret_entries_omitted, |report| {
            Ok(report.report.entries_omitted())
        })
    }
}

/// Stores in `ret_fields_omitted` how many fields were left out of the file
/// objects, which have a value that can't be read or that a manifest can't
/// hold: the names of owners that the user database does not have, the user
/// and group IDs 65535 and 4294967295, modification times before 1970 or
/// after 2554, the hash of the data of a regular file that a walk with
/// UAPI16_ADD_GRACEFUL may not read, and a UUID or a volume serial number of
/// a file system that the kernel doesn't tell, see UAPI16_FEATURE_FS_UUID.
/// One that the file system doesn't have is not counted, and neither is a
/// field of a feature that UAPI16_ADD_ONLY_AVAILABLE_FEATURES dropped.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_manifest_report_fields_omitted(
    report: *const uapi16_manifest_report,
    ret_fields_omitted: *mut u64,
) -> c_int {
    // SAFETY: by the rules of the caller `report` is NULL or a report that was
    // not freed, and `ret_fields_omitted` is NULL or valid for the write of
    // what is stored there.
    unsafe { uapi16_manifest_report::read(report, ret_fields_omitted, |report| Ok(report.report.fields_omitted())) }
}

/// Whether the feature `feature` was asked for and
/// UAPI16_ADD_ONLY_AVAILABLE_FEATURES dropped it from the manifest, as a file
/// system of the walk can't provide it. The manifest does not declare it then,
/// and no file object has its fields. false without the flag, for a feature
/// this library doesn't have, for UAPI16_FEATURE_NONE and for NULL.
#[no_mangle]
unsafe extern "C" fn uapi16_manifest_report_feature_dropped(
    report: *const uapi16_manifest_report,
    feature: FeatureNumber,
) -> bool {
    // SAFETY: by the rules of the caller `report` is NULL or a report that was
    // not freed.
    let report = unsafe { report.as_ref() };
    let feature = uapi16_feature_t::rust_of(feature);
    matches!((report, feature), (Some(report), Some(feature)) if report.report.features_dropped().contains(feature))
}

/// Frees a report. NULL is fine. Returns NULL.
#[no_mangle]
unsafe extern "C" fn uapi16_manifest_report_free(report: *mut uapi16_manifest_report) -> *mut uapi16_manifest_report {
    // SAFETY: by the rules of the caller `report` is NULL or a report that was
    // not freed, and nothing uses it after this call.
    unsafe { uapi16_manifest_report::free(report) }
}

/// Makes a reader of the manifest that the descriptor `fd` holds, and stores
/// it in `ret_reader`. It reads nothing: uapi16_reader_next() reads the root
/// first, and whatever is wrong with the manifest comes from there, as it
/// does where the descriptor holds nothing at all. The reader borrows `fd`
/// until it is freed: the caller keeps it open until then, and closes it
/// itself. A descriptor that does not block, such as a pipe that an event
/// loop waits on, works as well: where it has nothing right now,
/// uapi16_reader_next() returns -EAGAIN, and reads on with the next call.
///
/// Unless `fn` is NULL, the reader hands the signed part of the manifest to
/// `fn` with `userdata` as it reads it. The signed part is what the
/// signature objects sign: all that comes before the record separator of
/// the first of them, or in a manifest without one all that comes before
/// the record separator of the trailer. Those are the bytes as they are,
/// from the first one on: the record separators, empty records and
/// whitespace, and the objects of other media types that the reader passes
/// over. A caller verifies a signature with a hash of what `fn` gets. A
/// tool that derives the UUID or the volume serial number of a file system
/// from the manifest, as mkfs.erofs does, takes the SHA-256 hash of the same
/// bytes, so that the identifier stays when the manifest is signed.
///
/// `fn` gets them in order, each byte once, in pieces that are never empty
/// and never larger than UAPI16_RECORD_SIZE_MAX, so that an int holds the
/// size of each, as BIO_write() wants. It gets a piece once the reader took
/// what the piece belongs to, a record or what is between records, and
/// never anything past the signed part. The pieces are in a buffer of the
/// reader, never in memory of the caller. Once uapi16_reader_next() returned
/// UAPI16_READ_SIGNATURES_BEGIN or UAPI16_READ_END, `fn` has had all of the
/// signed part.
///
/// `fn` runs inside uapi16_reader_next(), on the thread that calls it, and
/// in no other call. It returns 0, or any other number that is not
/// negative, where it took the piece. A negative errno fails that
/// uapi16_reader_next() with UAPI16_ERROR_CALLBACK and that errno, and ends
/// the reader as a read that fails does: every later read fails with
/// UAPI16_ERROR_ENDED. -EAGAIN, -EWOULDBLOCK and -EINTR, which say that
/// nothing was lost, and a number below -4095 become -EIO, and the error
/// says what `fn` returned. So `userdata` lives until the reader is freed
/// or ended. `fn` may use the library on other objects, such as
/// uapi16_sha256_context_update() on its hash, but not on the reader, its free
/// function included, nor on anything the reader owns, such as the root
/// that uapi16_reader_root() returns, and it does not touch `*ret_object`
/// of the uapi16_reader_next() that runs it, as the rules at the top say.
/// It returns as functions do: no longjmp() out of it, and no C++
/// exception through it, which ends the process.
///
/// Nothing the reader hands out is checked against a signature. What the
/// objects say counts once a signature checked out over what `fn` got and
/// uapi16_reader_next() returned UAPI16_READ_END: the reader can still
/// refuse the manifest after UAPI16_READ_SIGNATURES_BEGIN, such as for a
/// trailer that is none. A manifest that comes to UAPI16_READ_END without
/// UAPI16_READ_SIGNATURES_BEGIN is not signed.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_reader_open(
    fd: c_int,
    r#fn: uapi16_signed_part_fn_t,
    userdata: *mut c_void,
    ret_reader: *mut *mut uapi16_reader,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorPlace::new(reterr_error) };
    // SAFETY: by the rules of the caller `fd` is one of its descriptors
    // unless it is negative.
    let fd = unsafe { Descriptor::new(fd) };
    // SAFETY: by the rules of the caller `fn` is NULL or a callback as
    // uapi16_signed_part_fn_t says, which takes `userdata` until the reader
    // is freed or ended.
    let callback = unsafe { SignedPartFn::new(r#fn, userdata) };
    let made = if !ret_reader.is_null() && reterr_error.is_clear() {
        // SAFETY: by the rules of the caller `fd` stays open until the
        // reader is freed, which is when it is dropped.
        unsafe { uapi16_reader::open(fd, callback) }
    } else {
        Err(uapi16_error::misuse())
    };
    // SAFETY: by the rules of the caller `ret_reader` is NULL or valid for the
    // write of a pointer.
    unsafe { uapi16_reader::returned(made, ret_reader, reterr_error) }
}

/// Makes a reader of the manifest of the `size` bytes at `data`, and stores
/// it in `ret_reader`. It reads nothing, as uapi16_reader_open() does. The
/// reader borrows the bytes and reads them a piece at a time, as it reads a
/// descriptor, and never copies all of them: the caller keeps them alive and
/// unchanged until uapi16_reader_free() returns, and it is the caller's
/// bug to free them or change them earlier. Nothing the reader hands out
/// points into them, so the file objects it read and the errors stay once
/// the bytes are gone. The reader is a reader as any other, and never
/// waits for more. A call that fails leaves the bytes with the caller.
///
/// Unless `fn` is NULL, the reader hands the signed part of the manifest to
/// `fn` with `userdata` as uapi16_reader_open() says. The pieces are in the
/// buffer of the reader, not in the bytes of the caller, so the bytes that
/// `fn` gets are the bytes the reader read.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_reader_open_memory(
    data: *const c_void,
    size: usize,
    r#fn: uapi16_signed_part_fn_t,
    userdata: *mut c_void,
    ret_reader: *mut *mut uapi16_reader,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorPlace::new(reterr_error) };
    // SAFETY: by the rules of the caller `data` is NULL or valid for the read
    // of `size` bytes, which do not change until the reader that the call
    // makes is freed, or until the call returns where it makes none.
    let bytes = unsafe { Bytes::new(data, size) };
    // SAFETY: by the rules of the caller `fn` is NULL or a callback as
    // uapi16_signed_part_fn_t says, which takes `userdata` until the reader
    // is freed or ended.
    let callback = unsafe { SignedPartFn::new(r#fn, userdata) };
    let made = if !ret_reader.is_null() && reterr_error.is_clear() {
        bytes.get().map(|bytes| {
            // SAFETY: the bytes stay where they are and as they are until
            // the reader is freed, which is when it is dropped, as the
            // caller says.
            unsafe { uapi16_reader::open_memory(bytes, callback) }
        })
    } else {
        Err(uapi16_error::misuse())
    };
    // SAFETY: by the rules of the caller `ret_reader` is NULL or valid for the
    // write of a pointer.
    unsafe { uapi16_reader::returned(made, ret_reader, reterr_error) }
}

/// Makes a reader that has no input of its own, and stores it in
/// `ret_reader`: its caller feeds it the manifest with uapi16_reader_feed(),
/// and says that it ended with uapi16_reader_feed_end(). It is for bytes
/// that come in callbacks of the caller, such as those of a download. Where
/// the reader needs more of them, uapi16_reader_next() returns -EAGAIN, as
/// for a descriptor that does not block, and reads on once it was fed. It
/// returns UAPI16_READ_END only after uapi16_reader_feed_end(): nothing may
/// follow the trailer, so the trailer is the last record only once the
/// input ended. Unless `fn` is NULL, the reader hands the signed part to
/// `fn` with `userdata`, as uapi16_reader_open() says.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_reader_new(
    r#fn: uapi16_signed_part_fn_t,
    userdata: *mut c_void,
    ret_reader: *mut *mut uapi16_reader,
) -> c_int {
    // SAFETY: by the rules of the caller `fn` is NULL or a callback as
    // uapi16_signed_part_fn_t says, which takes `userdata` until the reader
    // is freed or ended.
    let callback = unsafe { SignedPartFn::new(r#fn, userdata) };
    let made = if ret_reader.is_null() {
        Err(uapi16_error::misuse())
    } else {
        Ok(uapi16_reader::new(callback))
    };
    // SAFETY: by the rules of the caller `ret_reader` is NULL or valid for the
    // write of a pointer.
    unsafe { uapi16_reader::returned(made, ret_reader, ErrorPlace::NONE) }
}

/// Gives a reader of uapi16_reader_new() the `size` bytes at `data`, or as
/// many of them as it takes now, and stores how many it took in
/// `ret_taken`. It takes them up to the end of the record it reads, so it
/// never keeps more than one record: the caller keeps the rest. Once it
/// took the end of a record it takes none until uapi16_reader_next() or
/// uapi16_reader_next_signature() returned -EAGAIN: then the reader has done
/// all it could with what it has, and the caller gives it the rest. The
/// bytes are copied, and the call reads nothing, so nothing about the
/// manifest fails it: what is wrong with it comes from the next read. It
/// never runs the callback of the reader.
///
/// Fails with -EINVAL where `reader` or `ret_taken` is NULL, where `data`
/// is NULL and `size` is not 0, for a reader that has an input of its own,
/// and after uapi16_reader_feed_end(), and with -ESTALE, the errno of
/// UAPI16_ERROR_ENDED, where a read failed and ended the reader. It stores
/// no error.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_reader_feed(
    reader: *mut uapi16_reader,
    data: *const c_void,
    size: usize,
    ret_taken: *mut usize,
) -> c_int {
    // SAFETY: by the rules of the caller `reader` is NULL or an object that
    // nothing else uses during the call.
    let reader = unsafe { reader.as_mut() };
    // SAFETY: by the rules of the caller `data` is NULL or valid for the read
    // of `size` bytes during the call.
    let bytes = unsafe { Bytes::new(data, size) };
    // SAFETY: by the rules of the caller `ret_taken` is NULL or valid for the
    // write of a size.
    let ret_taken = unsafe { Place::new(ret_taken) };
    let fed = match (reader, ret_taken.needed()) {
        (Some(reader), Ok(ret_taken)) => bytes
            .get()
            .and_then(|bytes| reader.feed(bytes))
            .map(|taken| ret_taken.store(taken)),
        _ => Err(uapi16_error::misuse()),
    };
    ErrorPlace::NONE.returned(fed)
}

/// Says that the input of a reader of uapi16_reader_new() ended: the reader
/// reads what it was fed to its end, and takes nothing more. A record that
/// is cut there is one of a manifest that is not complete. A second call
/// changes nothing. Fails with -EINVAL for NULL and for a reader that has
/// an input of its own.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_reader_feed_end(reader: *mut uapi16_reader) -> c_int {
    // SAFETY: by the rules of the caller `reader` is NULL or an object that
    // nothing else uses during the call.
    unsafe { uapi16_reader::change(reader, uapi16_reader::feed_end) }
}

/// Stores the root of the manifest in `ret_root`: an object with the empty
/// name. It belongs to the reader and lives until the reader is freed.
/// -ENODATA before uapi16_reader_next() returned UAPI16_READ_ROOT.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_reader_root(
    reader: *const uapi16_reader,
    ret_root: *mut *const uapi16_file_object,
) -> c_int {
    let root = |reference: &uapi16_reader| {
        reference.process.check()?;
        if !reference.has_root {
            return Err(uapi16_error::absent());
        }
        // SAFETY: `reference` is the object at `reader`, so its root is in
        // bounds of it. The pointer comes from `reader` itself and not from
        // `reference`: the caller keeps it, and the next call that changes
        // the reader takes the reader as a whole, which ends every pointer
        // that came from an earlier reference to it. The root does not
        // change once the reader has it.
        Ok(unsafe { &raw const (*reader).root })
    };
    // SAFETY: by the rules of the caller `reader` is NULL or an object that
    // nothing changes during the call, and `ret_root` is NULL or valid for
    // the write of what is stored there.
    unsafe { uapi16_reader::read(reader, ret_root, root) }
}

/// Reads on, and returns what it read as a uapi16_read_t, or a negative
/// errno:
///
/// - UAPI16_READ_ROOT: the root was read and checked. This comes first,
///   once, and uapi16_reader_root() has the root from now on.
/// - UAPI16_READ_FILE: one file object, which is in `*ret_object`.
/// - UAPI16_READ_SIGNATURES_BEGIN: the file objects have ended, and signature
///   objects follow. The next call passes over them, and checks them.
/// - UAPI16_READ_END: the trailer was read and checked, and the manifest is
///   complete. Every later call returns this again.
/// - -EAGAIN: the descriptor does not block and has nothing right now, or
///   a fed reader needs to be fed, see uapi16_reader_feed(). The reader
///   lost nothing, and reads on with the next call. This is the one failure
///   that stores no error in `reterr_error`: a loop that waits for the
///   descriptor or the bytes gets it once a record, and passes the same
///   pointer to NULL again.
///
/// `ret_object` points to NULL or to a file object of the caller. Where it
/// points to NULL, a file object that is read is stored there as a new object.
/// Where it points to an object, that object is cleared and filled again,
/// and nothing of what it held before is left: the strings and bytes its
/// getters returned before are gone with it. So one object serves a whole
/// loop, as the buffer of getline() does. A call that reads no file object
/// leaves `*ret_object` as it is, one that returns UAPI16_READ_ROOT as well:
/// the root is no object of the caller. The object stays the caller's, to
/// free with uapi16_file_object_free(), also after a call that failed.
///
/// A name that comes again right after itself, or right after the entries
/// of the directory it names, fails the read with UAPI16_ERROR_MANIFEST,
/// and so does one that comes again later in a manifest that declares an
/// order. In a manifest that declares no order, the reader does not find a
/// name that comes again later, and hands it out once more. The
/// specification says a consumer should refuse a name that comes twice: a
/// caller that builds a tree from the file objects finds such a name
/// itself, or refuses a manifest whose root declares no order, see
/// uapi16_file_object_order(). Where a directory comes again so, its later
/// record gives the window of validity that the entries that follow it
/// inherit.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_reader_next(
    reader: *mut uapi16_reader,
    ret_object: *mut *mut uapi16_file_object,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorPlace::new(reterr_error) };
    // SAFETY: by the rules of the caller `reader` is NULL or an object that
    // nothing else uses during the call.
    let reader = unsafe { reader.as_mut() };
    // SAFETY: by the rules of the caller `ret_object` is NULL or valid for the
    // read and the write of a pointer, which is NULL or a file object that
    // nothing else uses during the call.
    let kept = unsafe { Refill::new(ret_object) };
    let read = match (reader, kept) {
        (Some(reader), Some(kept)) if reterr_error.is_clear() => reader.next(kept),
        _ => Err(uapi16_error::misuse().into()),
    };
    reterr_error.read(read)
}

/// Reads the next signature object, and returns what it read as a
/// uapi16_read_t, or a negative errno:
///
/// - UAPI16_READ_SIGNATURE: one signature object, which is in
///   `*ret_signature`.
/// - UAPI16_READ_END: the trailer was read and checked, and the manifest is
///   complete. Every later call returns this again.
/// - -EAGAIN, without an error in `reterr_error`, as of
///   uapi16_reader_next().
///
/// The signature objects come after the file objects: a call before
/// uapi16_reader_next() returned UAPI16_READ_SIGNATURES_BEGIN or
/// UAPI16_READ_END fails with -EINVAL. `ret_signature` points to NULL or to a
/// signature object of the caller, and is used as uapi16_reader_next() uses
/// its `ret_signature`. The object is freed with
/// uapi16_signature_object_free().
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_reader_next_signature(
    reader: *mut uapi16_reader,
    ret_signature: *mut *mut uapi16_signature_object,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorPlace::new(reterr_error) };
    // SAFETY: by the rules of the caller `reader` is NULL or an object that
    // nothing else uses during the call.
    let reader = unsafe { reader.as_mut() };
    // SAFETY: by the rules of the caller `ret_signature` is NULL or valid for
    // the read and the write of a pointer, which is NULL or a signature object
    // that nothing else uses during the call.
    let kept = unsafe { Refill::new(ret_signature) };
    let read = match (reader, kept) {
        (Some(reader), Some(kept)) if reterr_error.is_clear() => reader.next_signature(kept),
        _ => Err(uapi16_error::misuse().into()),
    };
    reterr_error.read(read)
}

/// Frees a reader, and its root with it. NULL is fine. Returns NULL. The
/// descriptor of the caller stays open.
#[no_mangle]
unsafe extern "C" fn uapi16_reader_free(reader: *mut uapi16_reader) -> *mut uapi16_reader {
    // SAFETY: by the rules of the caller `reader` is NULL or an object that
    // nothing uses any more.
    unsafe { uapi16_reader::free(reader) }
}

/// Starts a manifest on the descriptor `fd` with the root `root`, and stores
/// the writer in `ret_writer`. `root` is an object with the empty name, and
/// says what the manifest records and the order it lists its file objects
/// in, see uapi16_file_object_has_feature() and uapi16_file_object_order(). A
/// root whose order is UAPI16_ORDER_NONE makes a manifest that declares no
/// order. NULL is a new root, see uapi16_file_object_new(), which says
/// nothing else: the manifest records the default features and declares the
/// code point order. So the root of a reader starts a manifest that records
/// and declares what the one it read does. The writer borrows `fd` until it
/// is freed: the caller keeps it open until then, and closes it itself.
///
/// Unless `fn` is NULL, the writer hands what it writes of the signed part
/// to `fn` with `userdata`: the record of the root, which this call writes,
/// and the record of each file object, which uapi16_writer_write_file()
/// writes. `fn` gets each record once it went out, whole, and no signature
/// object and no trailer, which are no part of the signed part. So `fn` has
/// all of the signed part before the first uapi16_writer_write_signature(): a
/// signer finishes its digest then, and passes the signature it made to that
/// call. `fn` returns and has `userdata` live as uapi16_reader_open()
/// says, here until the writer is freed or ended. It may use the library
/// on other objects, but not on the writer, its free function included,
/// and it does not change the root or the file object of the call that
/// runs it, as the rules at the top say. A negative errno fails the call that
/// handed the record over with UAPI16_ERROR_CALLBACK, and ends the writer as a
/// write that fails does: the record is on the descriptor all the same, and
/// every later call fails with UAPI16_ERROR_ENDED, uapi16_writer_finish()
/// included. A callback that fails here fails this call, and the root stays on
/// the descriptor.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_writer_begin(
    fd: c_int,
    root: *const uapi16_file_object,
    r#fn: uapi16_signed_part_fn_t,
    userdata: *mut c_void,
    ret_writer: *mut *mut uapi16_writer,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorPlace::new(reterr_error) };
    // SAFETY: by the rules of the caller `root` is NULL or an object that
    // nothing changes during the call.
    let root = unsafe { root.as_ref() };
    // SAFETY: by the rules of the caller `fd` is one of its descriptors
    // unless it is negative.
    let fd = unsafe { Descriptor::new(fd) };
    // SAFETY: by the rules of the caller `fn` is NULL or a callback as
    // uapi16_signed_part_fn_t says, which takes `userdata` until the writer
    // is freed or ended.
    let callback = unsafe { SignedPartFn::new(r#fn, userdata) };
    let made = if !ret_writer.is_null() && reterr_error.is_clear() {
        // SAFETY: by the rules of the caller `fd` stays open until the
        // writer is freed, which is when it is dropped.
        unsafe { uapi16_writer::begin(fd, root, callback) }
    } else {
        Err(uapi16_error::misuse())
    };
    // SAFETY: by the rules of the caller `ret_writer` is NULL or valid for the
    // write of a pointer.
    unsafe { uapi16_writer::returned(made, ret_writer, reterr_error) }
}

/// Starts a writer of records on the descriptor `fd` behind a signed part
/// that the caller wrote there itself, byte for byte as the callback of a
/// reader got it, and stores the writer in `ret_writer`. It is for a signer
/// that adds a signature to a manifest that another program wrote, or that
/// was signed before: the callback of its reader writes the signed part to
/// `fd`, and once the reader read the trailer, which says that the manifest
/// is whole, the writer writes the signature objects that the reader read
/// and the one of the signer, then the trailer. It writes signature objects
/// and the trailer only: uapi16_writer_write_file() fails on it as after a
/// signature object. This call writes nothing. The writer does not know
/// how many records the signed part has, so its errors name no record. It
/// borrows `fd` as uapi16_writer_begin() does.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_writer_begin_signatures(
    fd: c_int,
    ret_writer: *mut *mut uapi16_writer,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorPlace::new(reterr_error) };
    // SAFETY: by the rules of the caller `fd` is one of its descriptors
    // unless it is negative.
    let fd = unsafe { Descriptor::new(fd) };
    let made = if !ret_writer.is_null() && reterr_error.is_clear() {
        // SAFETY: by the rules of the caller `fd` stays open until the
        // writer is freed, which is when it is dropped.
        unsafe { uapi16_writer::begin_signatures(fd) }
    } else {
        Err(uapi16_error::misuse())
    };
    // SAFETY: by the rules of the caller `ret_writer` is NULL or valid for the
    // write of a pointer.
    unsafe { uapi16_writer::returned(made, ret_writer, reterr_error) }
}

/// Writes the file object `object`. The writer checks it as a reader does: it
/// has no field of a feature the manifest does not record, it comes right
/// after the object of its directory, and it keeps to the order. An object
/// that is refused is not written, and the writer goes on as if it had not
/// been given it.
///
/// In a manifest that declares no order, the order of the names is not
/// checked. A name that comes again right after the entries of the directory
/// it names is still refused. One that comes again later is not found.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_writer_write_file(
    writer: *mut uapi16_writer,
    object: *const uapi16_file_object,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorPlace::new(reterr_error) };
    // SAFETY: by the rules of the caller `writer` is NULL or an object that
    // nothing else uses during the call, and `object` is NULL or an object
    // that nothing changes during it.
    let (writer, object) = unsafe { (writer.as_mut(), object.as_ref()) };
    let written = match (writer, object) {
        (Some(writer), Some(object)) if reterr_error.is_clear() => writer.write_file(object),
        _ => Err(uapi16_error::misuse()),
    };
    reterr_error.returned(written)
}

/// Writes the signature object `signature`. No file object can follow it: it
/// would be one the signature does not cover. The signature objects of a
/// manifest sign the manifest up to the first of them, which is all that the
/// writer wrote to its descriptor before the first call of this.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_writer_write_signature(
    writer: *mut uapi16_writer,
    signature: *const uapi16_signature_object,
    reterr_error: *mut *mut uapi16_error,
) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorPlace::new(reterr_error) };
    // SAFETY: by the rules of the caller `writer` is NULL or an object that
    // nothing else uses during the call, and `signature` is NULL or an object
    // that nothing changes during it.
    let (writer, signature) = unsafe { (writer.as_mut(), signature.as_ref()) };
    let written = match (writer, signature) {
        (Some(writer), Some(signature)) if reterr_error.is_clear() => writer.write_signature(signature),
        _ => Err(uapi16_error::misuse()),
    };
    reterr_error.returned(written)
}

/// Ends the manifest with its trailer. The writer is finished after this,
/// whether it succeeded or failed: a later finish writes nothing and
/// returns what this one returned, every other later call fails with
/// UAPI16_ERROR_ENDED, and uapi16_writer_free() frees it. A writer that a
/// write ended takes no finish either.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_writer_finish(writer: *mut uapi16_writer, reterr_error: *mut *mut uapi16_error) -> c_int {
    // SAFETY: by the rules of the caller `reterr_error` is NULL or valid for
    // the read and the write of a pointer that nothing else uses now.
    let reterr_error = unsafe { ErrorPlace::new(reterr_error) };
    // SAFETY: by the rules of the caller `writer` is NULL or an object that
    // nothing else uses during the call.
    let writer = unsafe { writer.as_mut() };
    let finished = match writer {
        Some(writer) if reterr_error.is_clear() => writer.finish(),
        _ => Err(uapi16_error::misuse()),
    };
    reterr_error.returned(finished)
}

/// Frees a writer of records. NULL is fine. Returns NULL. The descriptor of
/// the caller stays open.
#[no_mangle]
unsafe extern "C" fn uapi16_writer_free(writer: *mut uapi16_writer) -> *mut uapi16_writer {
    // SAFETY: by the rules of the caller `writer` is NULL or an object that
    // nothing uses any more.
    unsafe { uapi16_writer::free(writer) }
}

/// Makes a signature object of the mechanism `mechanism`, without a key and
/// without data, and stores it in `ret_signature`. The specification has
/// "openpgp" and "pkcs7".
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_signature_object_new(
    mechanism: *const c_char,
    ret_signature: *mut *mut uapi16_signature_object,
) -> c_int {
    // SAFETY: by the rules of the caller `mechanism` is NULL or a string
    // that does not change during the call.
    let mechanism = unsafe { Text::new(mechanism) };
    let made = if ret_signature.is_null() {
        Err(uapi16_error::misuse())
    } else {
        uapi16_signature_object::new(mechanism)
    };
    // SAFETY: by the rules of the caller `ret_signature` is NULL or valid for
    // the write of a pointer.
    unsafe { uapi16_signature_object::returned(made, ret_signature, ErrorPlace::NONE) }
}

/// Stores how the signature was made in `ret_mechanism`: its mechanism. The
/// string belongs to the object.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_signature_object_mechanism(
    signature: *const uapi16_signature_object,
    ret_mechanism: *mut *const c_char,
) -> c_int {
    // SAFETY: by the rules of the caller `signature` is NULL or an object that
    // nothing changes during the call, and `ret_mechanism` is NULL or valid
    // for the write of what is stored there.
    unsafe { uapi16_signature_object::read(signature, ret_mechanism, uapi16_signature_object::mechanism) }
}

/// Sets what identifies the key, such as its fingerprint: the `size` bytes
/// at `key`. A `key` of NULL takes it away.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_signature_object_set_key(
    signature: *mut uapi16_signature_object,
    key: *const c_void,
    size: usize,
) -> c_int {
    // SAFETY: by the rules of the caller `signature` is NULL or an object that
    // nothing else uses during the call.
    let signature = unsafe { signature.as_mut() };
    // SAFETY: by the rules of the caller `key` is NULL or valid for the
    // read of `size` bytes.
    let key = unsafe { Bytes::optional(key, size) };
    let set = signature.ok_or_else(uapi16_error::misuse).and_then(|signature| {
        let key = key.map(Bytes::get).transpose()?.map(<[u8]>::to_vec);
        signature.signature_mut().map(|signature| signature.set_key(key))
    });
    ErrorPlace::NONE.returned(set)
}

/// Stores what identifies the key in `ret_key`, and its size in `ret_size`. No
/// NUL ends the bytes. -ENODATA where the object has none. The bytes belong
/// to the object.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_signature_object_key(
    signature: *const uapi16_signature_object,
    ret_key: *mut *const c_void,
    ret_size: *mut usize,
) -> c_int {
    // SAFETY: by the rules of the caller `signature` is NULL or an object that
    // nothing changes during the call, and each of `ret_key` and `ret_size` is
    // NULL or valid for the write of what is stored there.
    unsafe {
        uapi16_signature_object::read_bytes(signature, ret_key, ret_size, |signature| {
            signature.signature()?.key().ok_or_else(uapi16_error::absent)
        })
    }
}

/// Sets the signature: the `size` bytes at `data`. A `data` of NULL takes it
/// away.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_signature_object_set_data(
    signature: *mut uapi16_signature_object,
    data: *const c_void,
    size: usize,
) -> c_int {
    // SAFETY: by the rules of the caller `signature` is NULL or an object that
    // nothing else uses during the call.
    let signature = unsafe { signature.as_mut() };
    // SAFETY: by the rules of the caller `data` is NULL or valid for the
    // read of `size` bytes.
    let data = unsafe { Bytes::optional(data, size) };
    let set = signature.ok_or_else(uapi16_error::misuse).and_then(|signature| {
        let data = data.map(Bytes::get).transpose()?.map(<[u8]>::to_vec);
        signature.signature_mut().map(|signature| signature.set_data(data))
    });
    ErrorPlace::NONE.returned(set)
}

/// Stores the signature in `ret_data`, and its size in `ret_size`. No NUL ends
/// the bytes. -ENODATA where the object has none. The bytes belong to the
/// object.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_signature_object_data(
    signature: *const uapi16_signature_object,
    ret_data: *mut *const c_void,
    ret_size: *mut usize,
) -> c_int {
    // SAFETY: by the rules of the caller `signature` is NULL or an object that
    // nothing changes during the call, and each of `ret_data` and `ret_size`
    // is NULL or valid for the write of what is stored there.
    unsafe {
        uapi16_signature_object::read_bytes(signature, ret_data, ret_size, |signature| {
            signature.signature()?.data().ok_or_else(uapi16_error::absent)
        })
    }
}

/// Frees a signature object. NULL is fine. Returns NULL.
#[no_mangle]
unsafe extern "C" fn uapi16_signature_object_free(
    signature: *mut uapi16_signature_object,
) -> *mut uapi16_signature_object {
    // SAFETY: by the rules of the caller `signature` is NULL or an object that
    // nothing uses any more.
    unsafe { uapi16_signature_object::free(signature) }
}
