// SPDX-License-Identifier: LGPL-2.1-or-later
//! uapi16_manifest_options, how a manifest writer writes a manifest, and
//! its functions.

use super::*;

/// Summary: create and set the options of a manifest writer
///
/// A uapi16_manifest_options holds the options of a manifest writer: the
/// features that the manifest records, which files of its tree it lists,
/// and whether the writer syncs a new file. uapi16_manifest_options_new()
/// creates options, and
/// uapi16_manifest_options_free() frees them. A writer copies the options
/// that it is created with.
///
/// Errors:
///
/// - EINVAL: `options` is NULL, or one of the `ret_` arguments is NULL.
/// - ECHILD: The function was called in the child of a fork(2) with an
///   object that the parent created.
#[derive(Debug)]
pub(super) struct uapi16_manifest_options {
    pub(super) options: ManifestOptions,
    pub(super) process: Process,
}

impl Object for uapi16_manifest_options {}

impl uapi16_manifest_options {
    /// New options, of this process.
    pub(super) fn new() -> uapi16_manifest_options {
        uapi16_manifest_options {
            options: ManifestOptions::new(),
            process: Process::current(),
        }
    }

    /// What uapi16_manifest_options_set_features() does, for the features
    /// of its list.
    pub(super) fn set_features(&mut self, features: Features) -> Result<(), uapi16_error> {
        self.process.check()?;
        self.options.features(features);
        Ok(())
    }

    /// What uapi16_manifest_options_add_feature() does with the feature
    /// with the number `feature`.
    pub(super) fn add_feature(&mut self, feature: FeatureNumber) -> Result<(), uapi16_error> {
        let feature = uapi16_feature_t::added(feature)?;
        self.process.check()?;
        self.options.features(self.options.features | feature);
        Ok(())
    }

    /// What uapi16_manifest_options_remove_feature() does with the feature
    /// with the number `feature`. One that this library doesn't have is
    /// off anyway.
    pub(super) fn remove_feature(&mut self, feature: FeatureNumber) -> Result<(), uapi16_error> {
        let feature = uapi16_feature_t::removed(feature)?;
        self.process.check()?;
        let kept = self.options.features.without(feature.unwrap_or(Features::NONE));
        self.options.features(kept);
        Ok(())
    }

    /// What uapi16_manifest_options_set_complete() does.
    pub(super) fn set_complete(&mut self, complete: CompleteNumber) -> Result<(), uapi16_error> {
        let complete = uapi16_complete_t::rust_of(complete)?;
        self.process.check()?;
        self.options.complete(complete);
        Ok(())
    }

    /// What uapi16_manifest_options_set_sync() does.
    pub(super) fn set_sync(&mut self, sync: bool) -> Result<(), uapi16_error> {
        self.process.check()?;
        self.options.sync(sync);
        Ok(())
    }

    /// The name of a new file as a caller passes it in `name`: a path,
    /// which is taken as the bytes it is, as Rust takes a `Path`, and not
    /// as UTF-8, as the other strings that go in are. A name that names no
    /// file below a directory is refused here, as an argument that is not
    /// valid, before anything is looked up.
    pub(super) fn file_name(name: Text<'_>) -> Result<PathBuf, uapi16_error> {
        let name = PathBuf::from(OsString::from_vec(name.get()?.into_bytes()));
        if NewFile::split(&name).is_none() {
            return Err(uapi16_error::misuse());
        }
        Ok(name)
    }

    /// What uapi16_manifest_writer_create_at() does with the copy of the
    /// name it is given. The writer has `dir` on loan: a file whose name
    /// has one component and what else the writer keeps in the directory of
    /// the file use `dir` itself.
    ///
    /// # Safety
    ///
    /// `dir` stays open until the writer this returns is dropped.
    pub(super) unsafe fn create_at(
        &self,
        dir: Descriptor<'_>,
        name: PathBuf,
    ) -> Result<uapi16_manifest_writer, uapi16_error> {
        // SAFETY: the writer keeps the `Lent` until it is dropped, and the
        // descriptor stays open for that long, as the caller says.
        let dir = unsafe { dir.lend::<Arc<OwnedFd>>() }?;
        self.process.check()?;
        let writer = self.options.create_at_lent(&dir, &name)?;
        Ok(uapi16_manifest_writer::new(writer.map_out(Output::NewFile), Some(dir)))
    }

    /// What uapi16_manifest_writer_open() does. The writer has `fd` on
    /// loan, and writes the manifest to it.
    ///
    /// # Safety
    ///
    /// `fd` stays open until the writer this returns is dropped.
    pub(super) unsafe fn open(&self, fd: Descriptor<'_>) -> Result<uapi16_manifest_writer, uapi16_error> {
        // SAFETY: the writer keeps the `Lent` until it is dropped, and the
        // descriptor stays open for that long, as the caller says.
        let out = unsafe { fd.lend::<File>() }?;
        self.process.check()?;
        let writer = self.options.open(Output::Descriptor(out))?;
        Ok(uapi16_manifest_writer::new(writer, None))
    }
}

/// uapi16_manifest_options_new() creates options with the default features,
/// for a manifest that lists every file of its tree and with syncing off,
/// and stores them in `*ret_options`. The default
/// features are those of a manifest that lists none: UAPI16_FEATURE_MODE,
/// UAPI16_FEATURE_UID, UAPI16_FEATURE_GID, UAPI16_FEATURE_SIZE,
/// UAPI16_FEATURE_SHA256, UAPI16_FEATURE_SYMLINK, UAPI16_FEATURE_DEVICE and
/// UAPI16_FEATURE_HARDLINK.
///
/// Return value: 0 on success, or a negative errno value on failure.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_manifest_options_new(ret_options: *mut *mut uapi16_manifest_options) -> c_int {
    let made = if ret_options.is_null() {
        Err(uapi16_error::misuse())
    } else {
        Ok(uapi16_manifest_options::new())
    };
    // SAFETY: by the rules of the caller `ret_options` is NULL or valid for
    // the write of a pointer.
    unsafe { uapi16_manifest_options::returned(made, ret_options, ErrorOut::NONE) }
}

/// uapi16_manifest_options_set_features() sets the features that the
/// manifest records to the `n_features` features at `features`, and no
/// others. If `features` is NULL or `n_features` is 0, the manifest records
/// no features. A feature that is listed twice counts once. On failure, the
/// options are unchanged. The partition features, see
/// uapi16_feature_name(3), are accepted here, but
/// uapi16_manifest_writer_create_at() and uapi16_manifest_writer_open()
/// refuse options that record them.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: The list contains UAPI16_FEATURE_NONE or a number above
///   INT_MAX.
/// - EOPNOTSUPP: The list contains a feature that this version of the
///   library does not define, and no value that fails with EINVAL.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_manifest_options_set_features(
    options: *mut uapi16_manifest_options,
    features: *const FeatureNumber,
    n_features: usize,
) -> c_int {
    // SAFETY: by the rules of the caller `features` is NULL, or aligned and
    // valid for the read of `n_features` features unless that count is 0 or
    // more than anything in memory holds, and they do not change during the
    // call.
    let features = unsafe { FeatureList::new(features, n_features) };
    // SAFETY: by the rules of the caller `options` is NULL or options that
    // nothing else uses during the call.
    let options = unsafe { options.as_mut() };
    let set = options
        .ok_or_else(uapi16_error::misuse)
        .and_then(|options| options.set_features(features.features()?));
    ErrorOut::NONE.returned(set)
}

/// uapi16_manifest_options_add_feature() adds the feature `feature` to the
/// features that the manifest records.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `feature` is UAPI16_FEATURE_NONE or a number above INT_MAX.
/// - EOPNOTSUPP: `feature` is a feature that this version of the library
///   does not define.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_manifest_options_add_feature(
    options: *mut uapi16_manifest_options,
    feature: FeatureNumber,
) -> c_int {
    // SAFETY: by the rules of the caller `options` is NULL or options that
    // nothing else uses during the call.
    let options = unsafe { options.as_mut() };
    let added = options
        .ok_or_else(uapi16_error::misuse)
        .and_then(|options| options.add_feature(feature));
    ErrorOut::NONE.returned(added)
}

/// uapi16_manifest_options_remove_feature() removes the feature `feature`
/// from the features that the manifest records. A feature that this
/// version of the library does not define cannot be recorded, so removing
/// it has no effect.
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EINVAL: `feature` is UAPI16_FEATURE_NONE or a number above INT_MAX.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_manifest_options_remove_feature(
    options: *mut uapi16_manifest_options,
    feature: FeatureNumber,
) -> c_int {
    // SAFETY: by the rules of the caller `options` is NULL or options that
    // nothing else uses during the call.
    let options = unsafe { options.as_mut() };
    let removed = options
        .ok_or_else(uapi16_error::misuse)
        .and_then(|options| options.remove_feature(feature));
    ErrorOut::NONE.returned(removed)
}

/// uapi16_manifest_options_set_complete() sets the completeness of the
/// manifest to `complete`, see uapi16_complete_t. By default the manifest
/// lists every file of its tree, UAPI16_COMPLETE_YES. The writer declares
/// it in the root that it writes, whatever the root that
/// uapi16_manifest_writer_add_object() adds declares, as it declares the
/// code point order. With UAPI16_COMPLETE_NO, a directory that files were
/// added below, and that was not added itself, is left out instead of made
/// up, and uapi16_manifest_writer_finish() does not fail with ENOENT for it.
/// With UAPI16_COMPLETE_NO_DIR, the manifest lists no directory but the
/// root: uapi16_manifest_writer_add_tree() adds what is in the directories
/// that it walks, but not the directories, and
/// uapi16_manifest_writer_add_object() refuses a directory with EBADMSG. No
/// directory below the top of a walk then drops a feature or fails the walk
/// with EOPNOTSUPP (UAPI16_ERROR_FEATURE_UNAVAILABLE), since nothing that
/// the manifest lists of it needs one, see
/// uapi16_manifest_writer_add_tree().
///
/// Return value: 0 on success, or a negative errno value on failure.
///
/// Errors:
///
/// - EOPNOTSUPP: `complete` is a value that this version of the library
///   does not define.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_manifest_options_set_complete(
    options: *mut uapi16_manifest_options,
    complete: CompleteNumber,
) -> c_int {
    // SAFETY: by the rules of the caller `options` is NULL or options that
    // nothing else uses during the call.
    let options = unsafe { options.as_mut() };
    let set = options
        .ok_or_else(uapi16_error::misuse)
        .and_then(|options| options.set_complete(complete));
    ErrorOut::NONE.returned(set)
}

/// uapi16_manifest_options_set_sync() sets whether
/// uapi16_manifest_writer_finish() syncs the new file of
/// uapi16_manifest_writer_create_at() and its directory before it returns.
/// By default it does not. The writer never syncs the file descriptor of
/// uapi16_manifest_writer_open(). Its caller must sync it if needed.
///
/// Return value: 0 on success, or a negative errno value on failure.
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
    ErrorOut::NONE.returned(set)
}

/// uapi16_manifest_options_free() frees `options`. `options` may be NULL.
///
/// Return value: NULL.
#[no_mangle]
pub(super) unsafe extern "C" fn uapi16_manifest_options_free(
    options: *mut uapi16_manifest_options,
) -> *mut uapi16_manifest_options {
    // SAFETY: by the rules of the caller `options` is NULL or options that
    // were not freed, and nothing uses them after this call.
    unsafe { uapi16_manifest_options::free(options) }
}
