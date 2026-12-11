// SPDX-License-Identifier: LGPL-2.1-or-later
//! uapi16_manifest_report, what a manifest lists, and its functions.

use super::*;

/// Summary: get the counts of a written manifest
///
/// A uapi16_manifest_report counts what a manifest lists, per file object,
/// so a file with three names counts three times.
/// uapi16_manifest_writer_finish_signed_part(),
/// uapi16_manifest_writer_finish() and
/// uapi16_manifest_writer_finish_unsigned() create one, and
/// uapi16_manifest_report_free() frees it. Any thread can read a report,
/// and so can the child of a fork(2).
///
/// Errors:
///
/// - EINVAL: `report` is NULL, or one of the `ret_` arguments is NULL.
#[derive(Debug)]
pub(super) struct uapi16_manifest_report {
    pub(super) report: ManifestReport,
}

impl Object for uapi16_manifest_report {}

/// uapi16_manifest_report_files() stores the number of regular files that
/// the manifest lists in `*ret_files`.
///
/// Return value: 0 on success, or a negative errno value on failure.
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

/// uapi16_manifest_report_directories() stores the number of directories
/// that the manifest lists, the root included, in `*ret_directories`.
///
/// Return value: 0 on success, or a negative errno value on failure.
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

/// uapi16_manifest_report_others() stores the number of other files that
/// the manifest lists in `*ret_others`: symbolic links, FIFOs, device nodes
/// and sockets.
///
/// Return value: 0 on success, or a negative errno value on failure.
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

/// uapi16_manifest_report_bytes() stores the total size of the regular files
/// in `*ret_bytes`. The data of a file with several names counts once for
/// each name.
///
/// Return value: 0 on success, or a negative errno value on failure.
#[no_mangle]
#[must_use]
unsafe extern "C" fn uapi16_manifest_report_bytes(report: *const uapi16_manifest_report, ret_bytes: *mut u64) -> c_int {
    // SAFETY: by the rules of the caller `report` is NULL or a report that was
    // not freed, and `ret_bytes` is NULL or valid for the write of what is
    // stored there.
    unsafe { uapi16_manifest_report::read(report, ret_bytes, |report| Ok(report.report.bytes())) }
}

/// uapi16_manifest_report_entries_omitted() stores in
/// `*ret_entries_omitted` the number of files that the walk of
/// uapi16_manifest_writer_add_tree() left out because of
/// UAPI16_ADD_GRACEFUL, see uapi16_add_flag_t. An omitted directory counts
/// once, whatever it contains. The manifest still declares what
/// uapi16_manifest_options_set_complete() set, so a caller that needs a
/// complete manifest must refuse one for which this is not 0.
///
/// Return value: 0 on success, or a negative errno value on failure.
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

/// uapi16_manifest_report_fields_omitted() stores in `*ret_fields_omitted`
/// the number of fields that the walk of uapi16_manifest_writer_add_tree()
/// left out of the file objects because it cannot read their value or a
/// manifest cannot hold it:
///
/// - the names of owners that the user database does not have
/// - the user and group IDs 65535 and 4294967295
/// - modification times before 1970 or after 2554
/// - the hash of the data of a regular file that a walk with
///   UAPI16_ADD_GRACEFUL may not read
/// - a file system UUID or volume serial number that the kernel does not
///   report, see UAPI16_ADD_ONLY_AVAILABLE_FEATURES
///
/// A field that the file system does not have is not counted, and neither
/// is a field of a feature that UAPI16_ADD_ONLY_AVAILABLE_FEATURES dropped.
///
/// Return value: 0 on success, or a negative errno value on failure.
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

/// uapi16_manifest_report_feature_dropped() returns whether
/// UAPI16_ADD_ONLY_AVAILABLE_FEATURES dropped the feature `feature` from the
/// manifest, because a file system of the walk cannot provide it. The
/// manifest does not declare a dropped feature, and no file object has its
/// fields.
///
/// Return value: true if the feature was dropped, and false otherwise,
/// including when `report` is NULL, or `feature` is UAPI16_FEATURE_NONE or
/// a feature that this version of the library does not define.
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

/// uapi16_manifest_report_free() frees `report`. `report` may be NULL.
///
/// Return value: NULL.
#[no_mangle]
pub(super) unsafe extern "C" fn uapi16_manifest_report_free(
    report: *mut uapi16_manifest_report,
) -> *mut uapi16_manifest_report {
    // SAFETY: by the rules of the caller `report` is NULL or a report that was
    // not freed, and nothing uses it after this call.
    unsafe { uapi16_manifest_report::free(report) }
}
