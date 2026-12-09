// SPDX-License-Identifier: LGPL-2.1-or-later
//! uapi16_manifest_report, what a manifest lists, and its functions.

use super::*;

/// Summary: counts of what a manifest writer wrote
///
/// What a manifest lists, counted per file object: a file with three names
/// counts three times. Made by uapi16_manifest_writer_finish_signed_part() and
/// uapi16_manifest_writer_finish(), and freed by
/// uapi16_manifest_report_free().
#[derive(Debug)]
pub(super) struct uapi16_manifest_report {
    pub(super) report: ManifestReport,
}

impl Object for uapi16_manifest_report {}

/// Stores in `ret_files` how many regular files the manifest lists.
#[no_mangle]
#[must_use]
pub(super) unsafe extern "C" fn uapi16_manifest_report_files(
    report: *const uapi16_manifest_report,
    ret_files: *mut u64,
) -> c_int {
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
pub(super) unsafe extern "C" fn uapi16_manifest_report_feature_dropped(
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
pub(super) unsafe extern "C" fn uapi16_manifest_report_free(
    report: *mut uapi16_manifest_report,
) -> *mut uapi16_manifest_report {
    // SAFETY: by the rules of the caller `report` is NULL or a report that was
    // not freed, and nothing uses it after this call.
    unsafe { uapi16_manifest_report::free(report) }
}
