// SPDX-License-Identifier: LGPL-2.1-or-later
//! Verifying the signatures of a manifest, as check does with --verify.
//!
//! Each certificate is trusted on its own, as systemd and erofs-utils
//! trust the certificates of manifests: no chain of certificates, and no
//! time of validity of a certificate. The manifest has its own.

use std::io::{self, Write};
use std::path::PathBuf;

use uapi16::{ErrorKind, SignatureObject, SignatureVerified, SignatureVerifier, Verdict};

use crate::failure::Failure;
use crate::keys;
use crate::pkcs7::{self, Pkcs7Verifier, Trusted};

/// Whether the mechanism `mechanism` of a signature, which the manifest
/// says, can go into a message as it is: short, and printable ASCII.
pub(crate) fn is_printable(mechanism: &str) -> bool {
    mechanism.len() < 32 && mechanism.bytes().all(|byte| byte.is_ascii_graphic() || byte == b' ')
}

/// What a writer whose verifier is `checks` failed with, `error`, as
/// `failed` makes a failure of it: for a new signature that the checks did
/// not verify, with why, where they know, as check says it.
pub(crate) fn refused(
    error: uapi16::Error,
    checks: &Verifiers,
    failed: impl FnOnce(uapi16::Error) -> Failure,
) -> Failure {
    let why = match error.kind() {
        ErrorKind::NotVerified => checks.why_unverified(),
        _ => None,
    };
    let failure = failed(error);
    match why {
        Some(why) => Failure::Message(format!("{} ({})", failure, why)),
        None => failure,
    }
}

/// The verifiers of the keys that --verify names. What is written to them
/// is the signed part, which goes to each of them, and they judge the
/// signature objects of their mechanisms, as the reader asks them to.
pub(crate) struct Verifiers {
    pkcs7: Option<Pkcs7Verifier>,
    /// The files of the keys.
    files: Vec<PathBuf>,
    /// What failed when something was written to them, which says it
    /// better than the error the library makes of it.
    failed: Option<Failure>,
}

impl Verifiers {
    /// No verifiers, for no --verify.
    pub(crate) fn none() -> Verifiers {
        Verifiers {
            pkcs7: None,
            files: Vec::new(),
            failed: None,
        }
    }

    /// The verifiers of the keys in the files `files`, each with
    /// certificates in PEM, for pkcs7.
    pub(crate) fn load(files: &[PathBuf]) -> Result<Verifiers, Failure> {
        let mut certificates = Vec::new();
        for path in files {
            let content = keys::read(path)?;
            certificates.extend(pkcs7::certificates(path, &content)?);
        }
        Verifiers::from_certificates(certificates, files)
    }

    /// The verifiers of the certificates `certificates`, for pkcs7, which
    /// the files `files` held.
    pub(crate) fn from_certificates(certificates: Vec<Trusted>, files: &[PathBuf]) -> Result<Verifiers, Failure> {
        let pkcs7 = match certificates.is_empty() {
            true => None,
            false => Some(Pkcs7Verifier::new(certificates)?),
        };
        Ok(Verifiers {
            pkcs7,
            files: files.to_vec(),
            failed: None,
        })
    }

    /// Whether they verify anything: whether --verify was given.
    pub(crate) fn verify_any(&self) -> bool {
        !self.files.is_empty()
    }

    /// The mechanisms they verify, as a message names them.
    pub(crate) fn wanted(&self) -> &'static str {
        pkcs7::MECHANISM
    }

    /// The files of their keys, as a message names them.
    pub(crate) fn against(&self) -> String {
        let files: Vec<String> = self.files.iter().map(|path| path.display().to_string()).collect();
        files.join(", ")
    }

    /// Why the signatures they judged did not verify, as a message says it,
    /// where they know, see [`Pkcs7Verifier::why_unverified`].
    pub(crate) fn why_unverified(&self) -> Option<String> {
        self.pkcs7.as_ref().and_then(Pkcs7Verifier::why_unverified)
    }

    /// What failed when something was written to them, if anything did.
    pub(crate) fn take_failure(&mut self) -> Option<Failure> {
        self.failed.take()
    }

    fn write_all_to_each(&mut self, bytes: &[u8]) -> io::Result<()> {
        if let Some(pkcs7) = &mut self.pkcs7 {
            pkcs7.write_all(bytes)?;
        }
        Ok(())
    }
}

impl SignatureVerifier for Verifiers {
    /// The mechanisms of the keys they have. Without keys they have none,
    /// and a reader takes them as no verifier.
    fn mechanisms(&self) -> Vec<String> {
        match self.pkcs7 {
            Some(_) => vec![pkcs7::MECHANISM.to_string()],
            None => Vec::new(),
        }
    }

    /// A signature whose key field names none of the keys is another key's,
    /// and decides nothing here. One that the key field names, or that
    /// names no key, holds or doesn't.
    fn verify(&mut self, signature: &SignatureObject) -> io::Result<Verdict> {
        let Some(pkcs7) = self.pkcs7.as_mut() else {
            return Ok(Verdict::Declined);
        };
        // An empty key names no key, as for systemd.
        if let Some(key) = signature.key().filter(|key| !key.is_empty()) {
            if !pkcs7.names_ours(key) {
                return Ok(Verdict::Declined);
            }
        }
        Ok(match pkcs7.verify(signature) {
            true => Verdict::Verified(SignatureVerified::assertion()),
            false => Verdict::Bad,
        })
    }
}

impl Write for Verifiers {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if let Err(error) = self.write_all_to_each(bytes) {
            self.failed = Some(Failure::Message(error.to_string()));
            return Err(error);
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
