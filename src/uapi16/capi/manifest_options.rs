// SPDX-License-Identifier: LGPL-2.1-or-later
//! uapi16_manifest_options, how a manifest writer writes a manifest, and
//! its functions.

use super::*;

/// Summary: options of a manifest writer
///
/// How a manifest writer writes a manifest: the features it records and
/// whether a new file is synced. Made by uapi16_manifest_options_new(),
/// which gives the default features and does not sync, and freed by
/// uapi16_manifest_options_free().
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

/// Makes options for a manifest writer with the default features and no
/// syncing, and stores them in `ret_options`. The default features are those
/// of a manifest that lists none: UAPI16_FEATURE_MODE, UAPI16_FEATURE_UID,
/// UAPI16_FEATURE_GID, UAPI16_FEATURE_SIZE, UAPI16_FEATURE_SHA256,
/// UAPI16_FEATURE_SYMLINK, UAPI16_FEATURE_DEVICE and
/// UAPI16_FEATURE_HARDLINK. They are freed with
/// uapi16_manifest_options_free().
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

/// Adds the feature `feature` to the features to record, the default ones
/// of new options or those of uapi16_manifest_options_set_features(). It
/// fails for a number that is no feature as that call does.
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

/// Takes the feature `feature` out of the features to record. A feature
/// that this library doesn't have is not recorded anyway, and changes
/// nothing. UAPI16_FEATURE_NONE and a number above INT_MAX fail with
/// -EINVAL.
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
    ErrorOut::NONE.returned(set)
}

/// Frees options. NULL is fine. Returns NULL, so that
/// `options = uapi16_manifest_options_free(options);` clears the pointer. A
/// writer that was made with them does not need them any more.
#[no_mangle]
pub(super) unsafe extern "C" fn uapi16_manifest_options_free(
    options: *mut uapi16_manifest_options,
) -> *mut uapi16_manifest_options {
    // SAFETY: by the rules of the caller `options` is NULL or options that
    // were not freed, and nothing uses them after this call.
    unsafe { uapi16_manifest_options::free(options) }
}
