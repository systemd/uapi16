// SPDX-License-Identifier: LGPL-2.1-or-later
//! The verdicts of a verifier of the caller on the signature objects of a
//! manifest, and the gate of a reader, which counts them. The library
//! verifies nothing itself: it hands the signed part and the signature
//! objects to the verifier, takes its word, and ends a manifest only where
//! its verdicts allow it.

use std::collections::HashSet;
use std::fmt::{self, Write as _};
use std::hash::{Hash, Hasher};
use std::io;
use std::ops::{BitAnd, BitOr, BitOrAssign};
use std::process;
#[cfg(target_has_atomic = "64")]
use std::sync::atomic::AtomicU64;
#[cfg(not(target_has_atomic = "64"))]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;

use crate::error::{Error, ErrorKind};
use crate::object::SignatureObject;
use crate::STRING_RULES;

/// What a verifier says of a signature object. Only [`Verdict::Verified`]
/// counts, and it carries a [`SignatureVerified`], which only
/// [`SignatureVerified::assertion`] makes: every place that claims a
/// verification says so in its code, and can be found by that word. A
/// later version may have more verdicts, as C keeps the numbers of a later
/// header, so a caller that matches on one says what it makes of the
/// others.
#[derive(Debug, PartialEq, Eq)]
#[must_use]
#[non_exhaustive]
pub enum Verdict {
    /// The verifier checked the signature against the signed part with a key
    /// it trusts, it holds, and the verifier needs no other: where it needs
    /// several signatures, this is the one that completes them, see
    /// [`SignatureVerifier`].
    Verified(SignatureVerified),
    /// The signature decides nothing: it is not the verifier's to judge, as
    /// it has no key that the signature names or doesn't take its algorithm,
    /// or it holds but doesn't complete what the verifier needs yet. It counts
    /// no more than [`Verdict::Bad`] does, and an error says which came.
    Declined,
    /// The verifier checked the signature against the signed part, and it
    /// does not hold.
    Bad,
}

/// That a verifier checked a signature object and that it holds, as
/// [`Verdict::Verified`] carries it. Nothing but
/// [`SignatureVerified::assertion`] makes one: no [`Default`], no
/// [`Clone`], no field to set.
///
/// ```compile_fail
/// let verified = uapi16::SignatureVerified(());
/// ```
///
/// ```compile_fail
/// let verified: uapi16::SignatureVerified = Default::default();
/// ```
///
/// ```compile_fail
/// let verified = uapi16::SignatureVerified::assertion();
/// let again = verified.clone();
/// ```
#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub struct SignatureVerified(());

impl SignatureVerified {
    /// The assertion of a verifier that it checked a signature object
    /// against the signed part with a key it trusts, that the signature
    /// holds, and that it needs no other. The library takes the verifier's
    /// word for it: it verifies nothing itself.
    pub fn assertion() -> SignatureVerified {
        SignatureVerified(())
    }
}

/// Judges the signature objects of the mechanisms it names, against the
/// signed part of a manifest. A [`Reader`](crate::Reader) writes the
/// signed part to it as its tee, and gives it each signature object of its
/// mechanisms once all of the signed part is written to it, see
/// [`Reader::open_with_verifier`](crate::Reader::open_with_verifier): one
/// object is both the tee and the judge, so the digest the verifier checks
/// against is the one it took, next to its keys, as sequoia's
/// VerificationHelper has it.
///
/// A verifier of `openpgp` takes only a signature of a binary document,
/// signature type 0x00, as the specification requires, and judges one of
/// any other type [`Verdict::Bad`].
///
/// [`Verdict::Verified`] says that the verifier needs no other signature:
/// once a signature object of a mechanism got it, no later one of that
/// mechanism reaches the verifier, and without
/// [`VerifyFlags::EVERY_MECHANISM`] no later one at all. So a verifier that
/// needs several signatures counts them itself, by the keys of its own they
/// held with, and says [`Verdict::Verified`] for the signature that
/// completes them and [`Verdict::Declined`] for a good signature before that
/// one. With four keys that all have to sign:
///
/// ```
/// # use std::io;
/// # use uapi16::{SignatureObject, SignatureVerified, SignatureVerifier, Verdict};
/// # struct Key;
/// # impl Key {
/// #     fn verifies(&self, _digest: &[u8], _signature: &SignatureObject) -> bool {
/// #         false
/// #     }
/// # }
/// struct AllFour {
///     keys: [Key; 4],
///     /// The digest of the signed part, which its Write impl takes.
///     digest: Vec<u8>,
///     signed: [bool; 4],
/// }
///
/// impl SignatureVerifier for AllFour {
///     fn mechanisms(&self) -> Vec<String> {
///         vec!["pkcs7".to_string()]
///     }
///
///     fn verify(&mut self, signature: &SignatureObject) -> io::Result<Verdict> {
///         let Some(key) = self.keys.iter().position(|key| key.verifies(&self.digest, signature)) else {
///             return Ok(Verdict::Bad);
///         };
///         self.signed[key] = true;
///         // Good, but only the signature that completes the four decides.
///         Ok(match self.signed == [true; 4] {
///             true => Verdict::Verified(SignatureVerified::assertion()),
///             false => Verdict::Declined,
///         })
///     }
/// }
/// ```
pub trait SignatureVerifier {
    /// The mechanisms whose signature objects this verifier judges, such as
    /// `vec!["pkcs7".to_string()]`, compared by their bytes. A reader asks
    /// once, when it gets the verifier, and never gives it a signature
    /// object of another mechanism.
    fn mechanisms(&self) -> Vec<String>;

    /// Judges `signature`. An error fails the call of the reader that
    /// asked, with an error of the kind [`ErrorKind::Callback`] whose
    /// [`Error::io_error`](crate::Error::io_error) is this one, and ends the
    /// reader, as an error of a tee does: one of the kind
    /// [`WouldBlock`](io::ErrorKind::WouldBlock) as well, which it has as
    /// the source of one of the kind Other then. The strings of `signature`
    /// are as the manifest has them, and can have control characters, which
    /// a verifier that prints them escapes. No signature covers its
    /// mechanism, its key and its extension fields, see [`SignatureObject`]:
    /// they can help to find the key to check the signature with, but the
    /// verifier must not let them change what a verified manifest means.
    fn verify(&mut self, signature: &SignatureObject) -> io::Result<Verdict>;
}

impl<V: SignatureVerifier + ?Sized> SignatureVerifier for &mut V {
    fn mechanisms(&self) -> Vec<String> {
        (**self).mechanisms()
    }

    fn verify(&mut self, signature: &SignatureObject) -> io::Result<Verdict> {
        (**self).verify(signature)
    }
}

impl<V: SignatureVerifier + ?Sized> SignatureVerifier for Box<V> {
    fn mechanisms(&self) -> Vec<String> {
        (**self).mechanisms()
    }

    fn verify(&mut self, signature: &SignatureObject) -> io::Result<Verdict> {
        (**self).verify(signature)
    }
}

/// The proof that a reader verified its manifest: it read the trailer, and
/// the verdicts of its verifier held, see [`Reader::open_with_verifier`].
/// Only [`Reader::verified`] makes one: it has no constructor, no
/// [`Default`], no [`Clone`], and nothing deserializes one. It belongs to
/// the reader that made it, see [`Unverified::into_verified`]. The crate
/// took the verifier's word for it, see [`SignatureVerified::assertion`].
///
/// A verified manifest need not be current: an older manifest signed with
/// the same key verifies as well. What makes a manifest expire is the
/// validity window of its root, which [`RootObject::check_validity`]
/// checks.
///
/// ```compile_fail
/// let proof = uapi16::ManifestVerified { reader: 0 };
/// ```
///
/// ```compile_fail
/// let proof = uapi16::ManifestVerified::default();
/// ```
///
/// [`Reader::open_with_verifier`]: crate::Reader::open_with_verifier
/// [`Reader::verified`]: crate::Reader::verified
/// [`RootObject::check_validity`]: crate::RootObject::check_validity
#[derive(Debug)]
pub struct ManifestVerified {
    /// The reader that made it, see [`Unverified`].
    reader: u64,
}

impl ManifestVerified {
    /// The proof of the reader number `reader`, which only the reader
    /// makes.
    pub(crate) fn new(reader: u64) -> ManifestVerified {
        ManifestVerified { reader }
    }
}

/// An object that a [`Reader`](crate::Reader) handed out before anything
/// checked it against a signature: the root file object and each file
/// object, as [`Object`](crate::Object) has them. [`Unverified::unverified`]
/// reads it, and says so where it is used, as Go's UnverifiedBody does.
/// [`Unverified::into_verified`] takes it out with the proof that the
/// manifest is verified.
///
/// It has no [`Deref`](std::ops::Deref), and no other way to the object:
///
/// ```compile_fail
/// # use uapi16::{FileObject, Unverified};
/// fn name(object: &Unverified<Box<FileObject>>) -> String {
///     object.name().to_string()
/// }
/// ```
///
/// ```compile_fail
/// # use uapi16::{FileObject, Unverified};
/// fn object(object: Unverified<Box<FileObject>>) -> Box<FileObject> {
///     object.into_value()
/// }
/// ```
///
/// Two compare equal where their objects do.
#[derive(Clone)]
pub struct Unverified<T> {
    value: T,
    /// The reader that handed it out.
    reader: u64,
}

impl<T> Unverified<T> {
    /// The object `value`, which the reader number `reader` hands out.
    pub(crate) fn new(value: T, reader: u64) -> Unverified<T> {
        Unverified { value, reader }
    }

    /// The object, before the manifest is verified, or of a manifest that
    /// is not to be. Nothing it says counts until a signature over it held.
    pub fn unverified(&self) -> &T {
        &self.value
    }

    /// The object, now that `proof` says that the manifest it is of is
    /// verified. Fails with an error of the kind
    /// [`ErrorKind::InvalidArgument`] where `proof` is of another reader,
    /// which says nothing about this object, and hands it back, as
    /// unverified as it was, see [`IntoVerifiedError`].
    pub fn into_verified(self, proof: &ManifestVerified) -> Result<T, IntoVerifiedError<T>> {
        if proof.reader != self.reader {
            let message = "the proof is of another reader, and says nothing about the object";
            return Err(IntoVerifiedError {
                error: Error::new(ErrorKind::InvalidArgument, message.to_string()),
                unverified: self,
            });
        }
        Ok(self.value)
    }

    /// The object, without a proof: for the C API, whose objects carry no
    /// type and whose proof is UAPI16_READ_END, and for the tests.
    #[cfg(any(feature = "capi", test))]
    pub(crate) fn into_value(self) -> T {
        self.value
    }
}

impl<T: fmt::Debug> fmt::Debug for Unverified<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Unverified").field(&self.value).finish()
    }
}

impl<T: PartialEq> PartialEq for Unverified<T> {
    fn eq(&self, other: &Unverified<T>) -> bool {
        self.value == other.value
    }
}

impl<T: Eq> Eq for Unverified<T> {}

impl<T: Hash> Hash for Unverified<T> {
    /// The hash of the object, as two compare equal where their objects do.
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.value.hash(state);
    }
}

/// The error of [`Unverified::into_verified`] with the proof of another
/// reader, which says nothing about the object: it hands the object back,
/// as unverified as it was, as [`AddTreeError`](crate::AddTreeError) hands
/// back a writer that walked nothing. It converts into the [`Error`] it
/// holds, so `?` takes it where the object is not needed.
pub struct IntoVerifiedError<T> {
    error: Error,
    unverified: Unverified<T>,
}

impl<T> IntoVerifiedError<T> {
    /// What the call failed with.
    pub fn error(&self) -> &Error {
        &self.error
    }

    /// The object the call took, as unverified as it was.
    pub fn into_inner(self) -> Unverified<T> {
        self.unverified
    }

    /// What the call failed with, without the object.
    pub fn into_error(self) -> Error {
        self.error
    }

    /// What the call failed with, and the object, as
    /// [`IntoVerifiedError::into_inner`] has it.
    pub fn into_parts(self) -> (Error, Unverified<T>) {
        (self.error, self.unverified)
    }
}

impl<T: fmt::Debug> fmt::Debug for IntoVerifiedError<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IntoVerifiedError")
            .field("error", &self.error)
            .field("unverified", &self.unverified)
            .finish()
    }
}

impl<T> fmt::Display for IntoVerifiedError<T> {
    /// What the error the call failed with says.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.error.fmt(f)
    }
}

impl<T: fmt::Debug> std::error::Error for IntoVerifiedError<T> {
    /// The source of the error the call failed with, as [`Error`] has it.
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        std::error::Error::source(&self.error)
    }
}

impl<T> From<IntoVerifiedError<T>> for Error {
    /// What the call failed with. The object goes.
    fn from(error: IntoVerifiedError<T>) -> Error {
        error.error
    }
}

/// The number of a new reader, which its [`Unverified`] objects and its
/// [`ManifestVerified`] carry, so that the proof of one reader takes no
/// object of another out. Every reader of the process gets one of its own.
#[cfg_attr(target_has_atomic = "64", allow(clippy::unnecessary_cast))]
pub(crate) fn reader_number() -> u64 {
    #[cfg(target_has_atomic = "64")]
    static NEXT: AtomicU64 = AtomicU64::new(0);
    #[cfg(not(target_has_atomic = "64"))]
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let mut number = NEXT.load(Ordering::Relaxed);
    loop {
        // A number that came twice would let the proof of one reader take
        // the objects of another out, so the count aborts where it would
        // run out, as that of an Arc does. That is out of reach with 64
        // bits, but comes after 2^32 readers of one process on a target
        // without 64-bit atomics.
        let Some(next) = number.checked_add(1) else {
            process::abort();
        };
        match NEXT.compare_exchange_weak(number, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return number as u64,
            Err(now) => number = now,
        }
    }
}

/// How the verdicts of the verifier of a reader count, see
/// [`Reader::set_verify_flags`](crate::Reader::set_verify_flags). Without a
/// flag, one signature object that the verifier judged [`Verdict::Verified`]
/// is enough. The flags combine with `|`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifyFlags(u8);

impl VerifyFlags {
    /// No flags: one signature object judged [`Verdict::Verified`] is enough.
    pub const NONE: VerifyFlags = VerifyFlags(0);
    /// Each mechanism of the verifier needs a signature object of its own
    /// that the verifier judged [`Verdict::Verified`], such as for a manifest
    /// that has to be signed with pkcs7 and with openpgp. Which keys and how
    /// many of them is up to the verifier, see [`SignatureVerifier`].
    pub const EVERY_MECHANISM: VerifyFlags = VerifyFlags(1 << 0);

    /// Whether every flag of `flags` is among these.
    pub const fn contains(self, flags: VerifyFlags) -> bool {
        self.0 & flags.0 == flags.0
    }
}

impl BitOr for VerifyFlags {
    type Output = VerifyFlags;

    fn bitor(self, other: VerifyFlags) -> VerifyFlags {
        VerifyFlags(self.0 | other.0)
    }
}

impl BitOrAssign for VerifyFlags {
    fn bitor_assign(&mut self, other: VerifyFlags) {
        self.0 |= other.0;
    }
}

impl BitAnd for VerifyFlags {
    type Output = VerifyFlags;

    fn bitand(self, other: VerifyFlags) -> VerifyFlags {
        VerifyFlags(self.0 & other.0)
    }
}

/// A mechanism of the verifier of a reader, and what came of it: how many
/// signature objects, and how many of them got each verdict.
#[derive(Debug)]
struct Mechanism {
    name: String,
    signatures: u64,
    verified: u64,
    declined: u64,
    bad: u64,
}

impl Mechanism {
    /// How many signature objects of it got no verdict.
    fn unjudged(&self) -> u64 {
        self.signatures
            .saturating_sub(self.verified)
            .saturating_sub(self.declined)
            .saturating_sub(self.bad)
    }
}

/// The verifier of a writer that has none: the default of [`Writer`],
/// [`ManifestWriter`] and [`SignedManifestWriter`] until they are given one,
/// see [`Writer::with_verifier`].
///
/// [`ManifestWriter`]: crate::ManifestWriter
/// [`SignedManifestWriter`]: crate::SignedManifestWriter
/// [`Writer`]: crate::Writer
/// [`Writer::with_verifier`]: crate::Writer::with_verifier
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct NoVerifier;

/// How a writer judges with its verifier, a `V`, see
/// [`Writer::with_verifier`]: the mechanisms of the verifier, which the
/// writer asked for once, whether the verifier takes the signed part,
/// which it does where it came before the writer wrote any of it, and how
/// the writer hands it the signed part and has it judge, which the writer
/// knows from where it took the verifier, so that it needs no more of a
/// `V` itself.
///
/// [`Writer::with_verifier`]: crate::Writer::with_verifier
pub(crate) struct WriterVerifier<V> {
    mechanisms: Vec<String>,
    takes_signed_part: bool,
    take: fn(&mut V, &[u8]) -> io::Result<()>,
    judge: fn(&mut V, &SignatureObject) -> Result<Verdict, Error>,
}

impl<V> fmt::Debug for WriterVerifier<V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WriterVerifier")
            .field("mechanisms", &self.mechanisms)
            .field("takes_signed_part", &self.takes_signed_part)
            .finish_non_exhaustive()
    }
}

/// Why a verifier of a writer took no signature object: it refused it,
/// after which the writer goes on, or it failed, which ends the writer.
#[derive(Debug)]
pub(crate) enum Untaken {
    Refused(Error),
    Failed(Error),
}

impl<V> WriterVerifier<V> {
    /// How a writer judges with `verifier`, a verifier of the caller, which
    /// takes the signed part where `takes_signed_part` says so. A verifier
    /// of no mechanism, or of one that no signature object can have, would
    /// take nothing, and is refused, as a reader refuses it.
    pub(crate) fn new(verifier: &V, takes_signed_part: bool) -> Result<WriterVerifier<V>, Error>
    where
        V: io::Write + SignatureVerifier,
    {
        Ok(WriterVerifier {
            mechanisms: Gate::checked_mechanisms(verifier.mechanisms())?,
            takes_signed_part,
            take: |verifier, piece| verifier.write_all(piece),
            judge: |verifier, signature| verifier.verify(signature).map_err(Error::verifier),
        })
    }

    /// How a writer of the C API judges with its verifier, of the
    /// mechanisms `mechanisms`, which takes the signed part where
    /// `takes_signed_part` says so. The writer of the C API judges the
    /// object of its caller in the call that is given it, see
    /// [`Writer::write_signature_judged`], so the writer never asks the
    /// verifier to judge on its own, which fails.
    ///
    /// [`Writer::write_signature_judged`]: crate::Writer::write_signature_judged
    #[cfg(feature = "capi")]
    pub(crate) fn from_mechanisms(mechanisms: Vec<String>, takes_signed_part: bool) -> Result<WriterVerifier<V>, Error>
    where
        V: io::Write,
    {
        Ok(WriterVerifier {
            mechanisms: Gate::checked_mechanisms(mechanisms)?,
            takes_signed_part,
            take: |verifier, piece| verifier.write_all(piece),
            judge: |_, _| {
                let message = "the writer of the C API judges the object of its caller in the call that is given it";
                Err(Error::new(ErrorKind::Callback, message.to_string()))
            },
        })
    }

    /// Whether the verifier takes the signed part.
    pub(crate) fn takes_signed_part(&self) -> bool {
        self.takes_signed_part
    }

    /// Hands `verifier` the piece `piece` of the signed part, where it
    /// takes it.
    pub(crate) fn take(&self, verifier: &mut V, piece: &[u8]) -> io::Result<()> {
        match self.takes_signed_part {
            true => (self.take)(verifier, piece),
            false => Ok(()),
        }
    }

    /// Judges `signature`, which the writer is to write as the record
    /// `record`, with `verifier`, as [`WriterVerifier::judge_with`] does.
    pub(crate) fn judge(
        &self,
        verifier: &mut V,
        signature: &SignatureObject,
        record: Option<u64>,
    ) -> Result<(), Untaken> {
        self.judge_with(verifier, signature, record, self.judge)
    }

    /// Judges `signature`, which the writer is to write as the record
    /// `record`, with `judge`, which is handed `verifier`: fine for one it
    /// judged [`Verdict::Verified`], refused for one it judged otherwise and
    /// for one of another mechanism, which it is never given, and failed
    /// where it failed. The errors name the mechanisms of the verifier,
    /// which came from the caller, and never one of the object.
    pub(crate) fn judge_with(
        &self,
        verifier: &mut V,
        signature: &SignatureObject,
        record: Option<u64>,
        judge: impl FnOnce(&mut V, &SignatureObject) -> Result<Verdict, Error>,
    ) -> Result<(), Untaken> {
        let names = |mechanisms: &[String]| {
            let names: Vec<String> = mechanisms
                .iter()
                .map(|mechanism| mechanism.escape_debug().to_string())
                .collect();
            names.join(", ")
        };
        if !self
            .mechanisms
            .iter()
            .any(|mechanism| mechanism == signature.mechanism())
        {
            let message = format!(
                "the signature object is of none of the mechanisms of the verifier of the writer, {}",
                names(&self.mechanisms)
            );
            return Err(Untaken::Refused(
                Error::new(ErrorKind::NotVerified, message).in_record(record),
            ));
        }
        let verdict = judge(verifier, signature).map_err(|e| Untaken::Failed(e.in_record(record)))?;
        let judged = match verdict {
            Verdict::Verified(_) => return Ok(()),
            Verdict::Declined => "declined (another key or algorithm, or good but not enough)",
            Verdict::Bad => "bad",
        };
        let message = format!(
            "the verifier of the writer, of {}, did not verify the signature object: {}",
            names(&self.mechanisms),
            judged
        );
        Err(Untaken::Refused(
            Error::new(ErrorKind::NotVerified, message).in_record(record),
        ))
    }
}

/// What a reader checks of the signature objects of its manifest: that it
/// has no more of them than the reader takes, and, where the reader has a
/// verifier, that the verdicts of the verifier allow the end of the
/// manifest. The reader of the crate counts each signature object as it
/// hands it out, and the C API with it, so the verdicts of both count the
/// same, and both end a manifest the same way.
///
/// It keeps the configuration of the reader, which closes at its first
/// read, and what came of each mechanism of the verifier: no count grows
/// with what the manifest names.
#[derive(Debug)]
pub(crate) struct Gate {
    /// The mechanisms of the verifier, in the order of its list, each once.
    /// None for a reader without a verifier.
    mechanisms: Vec<Mechanism>,
    flags: VerifyFlags,
    /// How many signature objects of other mechanisms came.
    others: u64,
    /// How many signature objects came, of any mechanism, and how many the
    /// reader takes.
    signatures: u64,
    max: u64,
    /// Whether the reader started reading, after which it takes no
    /// configuration.
    reading: bool,
}

impl Gate {
    /// The gate of a reader without a verifier, which takes
    /// [`DEFAULT_MAX_SIGNATURES`](crate::DEFAULT_MAX_SIGNATURES) signature
    /// objects.
    pub(crate) fn new() -> Gate {
        Gate {
            mechanisms: Vec::new(),
            flags: VerifyFlags::NONE,
            others: 0,
            signatures: 0,
            max: crate::DEFAULT_MAX_SIGNATURES,
            reading: false,
        }
    }

    /// Fails once the reader read: it is configured before its first read,
    /// so that nothing it reads chooses or relaxes what it checks.
    pub(crate) fn check_configurable(&self) -> Result<(), Error> {
        if self.reading {
            let message = "the reader read, and is configured before its first read";
            return Err(Error::new(ErrorKind::InvalidArgument, message.to_string()));
        }
        Ok(())
    }

    /// Notes the first read of the reader.
    pub(crate) fn start_reading(&mut self) {
        self.reading = true;
    }

    /// Sets how many signature objects the reader takes at most.
    pub(crate) fn set_max(&mut self, max: u64) -> Result<(), Error> {
        self.check_configurable()?;
        self.max = max;
        Ok(())
    }

    /// Sets how the verdicts count.
    pub(crate) fn set_flags(&mut self, flags: VerifyFlags) -> Result<(), Error> {
        self.check_configurable()?;
        self.flags = flags;
        Ok(())
    }

    /// Takes a verifier of the mechanisms `mechanisms`, see
    /// [`Gate::checked_mechanisms`]. A reader takes one verifier, before its
    /// first read.
    pub(crate) fn set_verifier(&mut self, mechanisms: Vec<String>) -> Result<(), Error> {
        self.check_configurable()?;
        if self.is_gated() {
            let message = "the reader has a verifier, and takes one";
            return Err(Error::new(ErrorKind::InvalidArgument, message.to_string()));
        }
        let mechanisms = Gate::checked_mechanisms(mechanisms)?;
        self.mechanisms = mechanisms
            .into_iter()
            .map(|name| Mechanism {
                name,
                signatures: 0,
                verified: 0,
                declined: 0,
                bad: 0,
            })
            .collect();
        Ok(())
    }

    /// The mechanisms `mechanisms` of a verifier, each once, in the order
    /// they first come in. A verifier of no mechanism would verify nothing,
    /// and one of a mechanism with a NUL or a noncharacter, which no
    /// signature object has, would wait for what can't come: both are
    /// refused. The empty string is a mechanism a signature object can
    /// have.
    pub(crate) fn checked_mechanisms(mechanisms: Vec<String>) -> Result<Vec<String>, Error> {
        if mechanisms.is_empty() {
            let message = "the verifier has no mechanism, and would verify nothing";
            return Err(Error::new(ErrorKind::InvalidArgument, message.to_string()));
        }
        if mechanisms.iter().any(|mechanism| !STRING_RULES.admits(mechanism)) {
            let message = "a mechanism of the verifier has a NUL or a noncharacter, which no signature object has";
            return Err(Error::new(ErrorKind::InvalidArgument, message.to_string()));
        }
        let mut seen = HashSet::new();
        Ok(mechanisms
            .into_iter()
            .filter(|mechanism| seen.insert(mechanism.clone()))
            .collect())
    }

    /// Whether the reader has a verifier, which its end depends on.
    pub(crate) fn is_gated(&self) -> bool {
        !self.mechanisms.is_empty()
    }

    /// Counts the signature object `signature` of the record `record`,
    /// before anything else sees it: fails for one past the most the
    /// reader takes, whatever its mechanism. Returns where its mechanism is
    /// among those of the verifier, if it is one of them.
    pub(crate) fn count_signature(&mut self, signature: &SignatureObject, record: u64) -> Result<Option<usize>, Error> {
        self.signatures = self.signatures.saturating_add(1);
        if self.signatures > self.max {
            return Err(Error::too_many_read(self.max).in_record(record));
        }
        let at = self
            .mechanisms
            .iter()
            .position(|mechanism| mechanism.name == signature.mechanism());
        match at {
            Some(at) => self.mechanisms[at].signatures += 1,
            None => self.others += 1,
        }
        Ok(at)
    }

    /// Where the mechanism of `signature` is among those of the verifier,
    /// if it is one of them.
    #[cfg(feature = "capi")]
    pub(crate) fn mechanism(&self, signature: &SignatureObject) -> Option<usize> {
        self.mechanisms
            .iter()
            .position(|mechanism| mechanism.name == signature.mechanism())
    }

    /// Whether the verdict on a signature object of the mechanism `at` of
    /// the verifier can change the end: not once one of that mechanism got
    /// [`Verdict::Verified`], and without [`VerifyFlags::EVERY_MECHANISM`]
    /// not once any did.
    pub(crate) fn wants(&self, at: usize) -> bool {
        match self.flags.contains(VerifyFlags::EVERY_MECHANISM) {
            true => self.mechanisms[at].verified == 0,
            false => self.mechanisms.iter().all(|mechanism| mechanism.verified == 0),
        }
    }

    /// Counts the verdict `verdict` on a signature object of the mechanism
    /// `at` of the verifier, where it can still change the end.
    pub(crate) fn count_verdict(&mut self, at: usize, verdict: &Verdict) {
        if !self.wants(at) {
            return;
        }
        let mechanism = &mut self.mechanisms[at];
        match verdict {
            Verdict::Verified(_) => mechanism.verified += 1,
            Verdict::Declined => mechanism.declined += 1,
            Verdict::Bad => mechanism.bad += 1,
        }
    }

    /// The end of the manifest, at the trailer of the record `record`: fine
    /// for a reader without a verifier, and for one whose verdicts allow
    /// it. Otherwise an error of the kind [`ErrorKind::Unsigned`] where the
    /// verifier lacks signature objects of its mechanisms, and of the kind
    /// [`ErrorKind::NotVerified`] where it has some, but not one judged
    /// [`Verdict::Verified`] that it needs: any one, or one of each
    /// mechanism with [`VerifyFlags::EVERY_MECHANISM`]. The errors name the
    /// mechanisms of the verifier, which came from the caller, and never
    /// one of the manifest.
    pub(crate) fn end(&self, record: Option<u64>) -> Result<(), Error> {
        if !self.is_gated() {
            return Ok(());
        }
        let every = self.flags.contains(VerifyFlags::EVERY_MECHANISM);
        let missing: Vec<&Mechanism> = self
            .mechanisms
            .iter()
            .filter(|mechanism| mechanism.signatures == 0)
            .collect();
        let unsigned = match every {
            true => !missing.is_empty(),
            false => missing.len() == self.mechanisms.len(),
        };
        if unsigned {
            return Err(Error::new(ErrorKind::Unsigned, self.unsigned_message(&missing)).in_record(record));
        }
        let unverified: Vec<&Mechanism> = self
            .mechanisms
            .iter()
            .filter(|mechanism| mechanism.verified == 0)
            .collect();
        let verified = match every {
            true => unverified.is_empty(),
            false => unverified.len() < self.mechanisms.len(),
        };
        if !verified {
            let message = Gate::not_verified_message(&unverified);
            return Err(Error::new(ErrorKind::NotVerified, message).in_record(record));
        }
        Ok(())
    }

    /// What an error says where no signature object of the mechanisms
    /// `missing` came, with how many of other mechanisms did.
    fn unsigned_message(&self, missing: &[&Mechanism]) -> String {
        let mut message = format!("no signature object of {} came", Gate::named(missing));
        match self.others {
            0 => {}
            1 => message.push_str(", and 1 of another mechanism did"),
            others => {
                let _ = write!(message, ", and {} of other mechanisms did", others);
            }
        }
        message
    }

    /// What an error says where none of the signature objects of the
    /// mechanisms `unverified` got the verdict they need: how many came of
    /// each, and how many got which verdict.
    fn not_verified_message(unverified: &[&Mechanism]) -> String {
        let mut message = format!("no signature object of {} verified: ", Gate::named(unverified));
        let signed: Vec<&&Mechanism> = unverified.iter().filter(|mechanism| mechanism.signatures > 0).collect();
        for (i, mechanism) in signed.iter().enumerate() {
            if i > 0 {
                message.push_str("; ");
            }
            match unverified.len() {
                1 => {
                    let _ = write!(message, "{} came", mechanism.signatures);
                }
                _ => {
                    let _ = write!(
                        message,
                        "{} of {} came",
                        mechanism.signatures,
                        mechanism.name.escape_debug()
                    );
                }
            }
            if mechanism.bad > 0 {
                let _ = write!(message, ", {} bad", mechanism.bad);
            }
            if mechanism.declined > 0 {
                let _ = write!(
                    message,
                    ", {} declined (another key or algorithm, or good but not enough)",
                    mechanism.declined
                );
            }
            if mechanism.unjudged() > 0 {
                let _ = write!(message, ", {} without a verdict", mechanism.unjudged());
            }
        }
        message
    }

    /// The mechanisms `mechanisms`, which came from the caller, as a
    /// message names them: escaped, as a string of a manifest would be, and
    /// with "or" in front of the last.
    fn named(mechanisms: &[&Mechanism]) -> String {
        let names: Vec<String> = mechanisms
            .iter()
            .map(|mechanism| mechanism.name.escape_debug().to_string())
            .collect();
        match names.split_last() {
            Some((last, [])) => last.clone(),
            Some((last, rest)) => format!("{} or {}", rest.join(", "), last),
            None => String::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::seeded::{Case, Input, Judging, Manifest};
    use crate::testing::{name, unordered_root, Random, Script, PIECES};
    use crate::{Fed, FileObject, Object, Reader};
    use std::io::{Read, Write};

    /// A manifest with a file object and the signature objects
    /// `signatures` behind it, each a mechanism and its data.
    fn signed(signatures: &[(&str, &str)]) -> Vec<u8> {
        let mut writer = crate::testing::begun(Vec::new(), &unordered_root()).unwrap();
        writer.set_max_signatures(u64::MAX).unwrap();
        writer.write_file(&FileObject::new(name("a"))).unwrap();
        for &(mechanism, data) in signatures {
            let mut signature = SignatureObject::new(mechanism);
            signature.set_data(Some(data.as_bytes().to_vec()));
            writer.write_signature(&signature).unwrap();
        }
        writer.finish().unwrap()
    }

    /// The signed part of `bytes`, as the tee of a reader gets it.
    fn signed_part_of(bytes: &[u8]) -> Vec<u8> {
        let mut reader = Reader::open_with_tee(bytes, Vec::new());
        reader.by_ref().for_each(drop);
        reader.into_parts().1
    }

    /// The record of the trailer of a manifest from [`signed`] with
    /// `signatures` signature objects: the root is record 0, and the file
    /// object record 1.
    fn trailer_of(signatures: usize) -> u64 {
        2 + signatures as u64
    }

    /// What a reader of `bytes` with the verifier `verifier` and the flags
    /// `flags` comes to: the number of objects it handed out where it read
    /// the manifest to its end, or the error that ended it, and the
    /// verifier. Either way it hands out nothing more after that, and is at
    /// the end only where no error ended it.
    fn verdict<T: Write + SignatureVerifier>(
        bytes: &[u8],
        verifier: T,
        flags: VerifyFlags,
    ) -> (Result<usize, Error>, T) {
        let mut reader = Reader::open_with_verifier(bytes, verifier);
        reader.set_verify_flags(flags).unwrap();
        let mut objects = 0;
        let read = loop {
            match reader.next() {
                Some(Ok(_)) => objects += 1,
                Some(Err(e)) => break Err(e),
                None => break Ok(objects),
            }
        };
        assert!(reader.next().is_none());
        assert_eq!(reader.is_at_end(), read.is_ok());
        // A reader with a verifier is at the end where its verdict held.
        assert_eq!(reader.verified().is_ok(), read.is_ok());
        (read, reader.into_parts().1)
    }

    /// What a reader with a [`Script`] of `mechanisms` comes to for the
    /// signature objects `signatures`: the error, where the read failed,
    /// and the signature objects the verifier judged.
    fn scripted(
        signatures: &[(&str, &str)],
        mechanisms: &[&str],
        flags: VerifyFlags,
    ) -> (Result<usize, Error>, Vec<String>) {
        let (read, script) = verdict(&signed(signatures), Script::new(mechanisms), flags);
        (read, script.judged)
    }

    /// The kind of the error of `read`, its record and what it says.
    fn failure(read: Result<usize, Error>) -> (ErrorKind, Option<u64>, String) {
        let e = read.unwrap_err();
        (e.kind(), e.record_number(), e.to_string())
    }

    /// One signature object that the verifier judged verified ends the
    /// manifest, whatever came before it. The verifier judges each one of
    /// its mechanisms once, in the order of the manifest, up to the one it
    /// verified, and none of other mechanisms. Without one, the read of the
    /// trailer fails: unsigned where none of its mechanisms came, and not
    /// verified where they did, and the error counts their verdicts and the
    /// signature objects of other mechanisms.
    #[test]
    fn any_signature_verifies() {
        let pkcs7 = &["pkcs7"][..];
        let signatures = [
            ("pkcs7", "bad"),
            ("x-other", "good"),
            ("pkcs7", "declined"),
            ("pkcs7", "good"),
        ];
        let (read, judged) = scripted(
            &[&signatures[..], &[("pkcs7", "good"), ("pkcs7", "bad")][..]].concat(),
            pkcs7,
            VerifyFlags::NONE,
        );
        assert_eq!(read.unwrap(), 8);
        assert_eq!(judged, ["pkcs7:bad", "pkcs7:declined", "pkcs7:good"]);

        let (read, judged) = scripted(&[("pkcs7", "bad"), ("pkcs7", "bad")], pkcs7, VerifyFlags::NONE);
        assert_eq!(judged.len(), 2);
        assert_eq!(
            failure(read),
            (
                ErrorKind::NotVerified,
                Some(trailer_of(2)),
                "manifest record 4: no signature object of pkcs7 verified: 2 came, 2 bad".to_string()
            )
        );
        let (read, _) = scripted(
            &[("pkcs7", "declined"), ("pkcs7", "bad"), ("pkcs7", "declined")],
            pkcs7,
            VerifyFlags::NONE,
        );
        assert_eq!(
            failure(read).2,
            concat!(
                "manifest record 5: no signature object of pkcs7 verified: 3 came, 1 bad, 2 declined ",
                "(another key or algorithm, or good but not enough)"
            )
        );
        let (read, judged) = scripted(&[], pkcs7, VerifyFlags::NONE);
        assert!(judged.is_empty());
        assert_eq!(
            failure(read),
            (
                ErrorKind::Unsigned,
                Some(trailer_of(0)),
                "manifest record 2: no signature object of pkcs7 came".to_string()
            )
        );
        let others = [("openpgp", "good"), ("x-other", "bad")];
        let (read, judged) = scripted(&others, pkcs7, VerifyFlags::NONE);
        assert!(judged.is_empty());
        assert_eq!(
            failure(read).2,
            "manifest record 4: no signature object of pkcs7 came, and 2 of other mechanisms did"
        );
        let (read, _) = scripted(&others[..1], pkcs7, VerifyFlags::NONE);
        assert_eq!(
            failure(read).2,
            "manifest record 3: no signature object of pkcs7 came, and 1 of another mechanism did"
        );

        // A verifier of two mechanisms takes either, and counts each.
        let both = &["pkcs7", "openpgp"][..];
        assert_eq!(scripted(&[("openpgp", "good")], both, VerifyFlags::NONE).0.unwrap(), 3);
        let (read, judged) = scripted(
            &[("pkcs7", "bad"), ("x-other", "good"), ("openpgp", "declined")],
            both,
            VerifyFlags::NONE,
        );
        assert_eq!(judged, ["pkcs7:bad", "openpgp:declined"]);
        assert_eq!(
            failure(read).2,
            concat!(
                "manifest record 5: no signature object of pkcs7 or openpgp verified: 1 of pkcs7 came, 1 bad; ",
                "1 of openpgp came, 1 declined (another key or algorithm, or good but not enough)"
            )
        );
        let (read, _) = scripted(&[("x-other", "good")], both, VerifyFlags::NONE);
        assert_eq!(
            failure(read).2,
            "manifest record 3: no signature object of pkcs7 or openpgp came, and 1 of another mechanism did"
        );
    }

    /// With EVERY_MECHANISM each mechanism of the verifier needs a
    /// signature object of its own that the verifier judged verified. One
    /// that has it gets no later one judged, the others do. A mechanism
    /// that no signature object came of makes the manifest unsigned, which
    /// comes before one that got no verdict that counts.
    #[test]
    fn every_mechanism_verifies() {
        let both = &["pkcs7", "openpgp"][..];
        let every = VerifyFlags::EVERY_MECHANISM;
        let signatures = [
            ("pkcs7", "good"),
            ("openpgp", "bad"),
            ("pkcs7", "good"),
            ("openpgp", "good"),
            ("openpgp", "good"),
        ];
        let (read, judged) = scripted(&signatures, both, every);
        assert_eq!(read.unwrap(), 7);
        assert_eq!(judged, ["pkcs7:good", "openpgp:bad", "openpgp:good"]);
        let (read, _) = scripted(&[("pkcs7", "good")], both, every);
        assert_eq!(
            failure(read),
            (
                ErrorKind::Unsigned,
                Some(trailer_of(1)),
                "manifest record 3: no signature object of openpgp came".to_string()
            )
        );
        let (read, _) = scripted(&[("pkcs7", "good"), ("openpgp", "bad")], both, every);
        assert_eq!(
            failure(read),
            (
                ErrorKind::NotVerified,
                Some(trailer_of(2)),
                "manifest record 4: no signature object of openpgp verified: 1 came, 1 bad".to_string()
            )
        );
        // Unsigned before not verified, and both named where both lack.
        let (read, _) = scripted(&[("openpgp", "bad")], both, every);
        assert_eq!(failure(read).2, "manifest record 3: no signature object of pkcs7 came");
        let (read, _) = scripted(&[("x-other", "good")], both, every);
        assert_eq!(
            failure(read).2,
            "manifest record 3: no signature object of pkcs7 or openpgp came, and 1 of another mechanism did"
        );
        let (read, _) = scripted(&[("pkcs7", "bad"), ("openpgp", "declined")], both, every);
        assert_eq!(
            failure(read).2,
            concat!(
                "manifest record 4: no signature object of pkcs7 or openpgp verified: 1 of pkcs7 came, 1 bad; ",
                "1 of openpgp came, 1 declined (another key or algorithm, or good but not enough)"
            )
        );
        // One mechanism alone is the same as without the flag.
        assert_eq!(scripted(&[("pkcs7", "good")], &["pkcs7"], every).0.unwrap(), 3);
        assert_eq!(VerifyFlags::NONE | VerifyFlags::EVERY_MECHANISM, every);
        assert!(every.contains(VerifyFlags::NONE) && !VerifyFlags::NONE.contains(every));
        let mut flags = VerifyFlags::NONE;
        flags |= every;
        assert_eq!((flags & every, VerifyFlags::default()), (every, VerifyFlags::NONE));
    }

    /// Four keys that all have to sign, which a verifier counts by the key
    /// a good signature held with: "good:2" held with key 2.
    #[derive(Debug, Default)]
    struct AllFour {
        signed: [bool; 4],
        judged: usize,
    }

    impl Write for AllFour {
        fn write(&mut self, piece: &[u8]) -> io::Result<usize> {
            Ok(piece.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl SignatureVerifier for AllFour {
        fn mechanisms(&self) -> Vec<String> {
            vec!["pkcs7".to_string()]
        }

        fn verify(&mut self, signature: &SignatureObject) -> io::Result<Verdict> {
            self.judged += 1;
            let data = std::str::from_utf8(signature.data().unwrap_or_default()).unwrap();
            let Some(key) = data.strip_prefix("good:").and_then(|key| key.parse::<usize>().ok()) else {
                return Ok(Verdict::Bad);
            };
            self.signed[key] = true;
            Ok(match self.signed == [true; 4] {
                true => Verdict::Verified(SignatureVerified::assertion()),
                false => Verdict::Declined,
            })
        }
    }

    /// A threshold is the verifier's: it says verified for the signature
    /// that completes what it needs, and declined for a good one before.
    /// With all four keys that sign, in any order and with other
    /// signatures between them, the manifest ends, and a key that signed
    /// twice counts once. With three it is not verified, and the error
    /// counts their good signatures among the declined ones. A verifier that
    /// says verified for every good signature is asked once, for the first
    /// of them.
    #[test]
    fn thresholds() {
        let signatures = [
            ("pkcs7", "good:2"),
            ("pkcs7", "bad"),
            ("openpgp", "good:1"),
            ("pkcs7", "good:0"),
            ("pkcs7", "good:2"),
            ("pkcs7", "good:3"),
            ("pkcs7", "good:1"),
            ("pkcs7", "good:0"),
        ];
        let (read, four) = verdict(&signed(&signatures), AllFour::default(), VerifyFlags::NONE);
        assert_eq!(read.unwrap(), 10);
        assert_eq!(four.judged, 6);
        let (read, four) = verdict(&signed(&signatures[..6]), AllFour::default(), VerifyFlags::NONE);
        assert_eq!(four.judged, 5);
        assert_eq!(
            failure(read).2,
            concat!(
                "manifest record 8: no signature object of pkcs7 verified: 5 came, 1 bad, 4 declined ",
                "(another key or algorithm, or good but not enough)"
            )
        );
        let goods = [("pkcs7", "good"), ("pkcs7", "good"), ("pkcs7", "good")];
        let (read, judged) = scripted(&goods, &["pkcs7"], VerifyFlags::NONE);
        assert_eq!((read.unwrap(), judged.len()), (5, 1));
    }

    /// A verifier that fails ends the reading where it failed, also one
    /// that would block, whose error is the source of one of the kind Other
    /// then: what it missed is gone. A reader whose verifier the reader
    /// can't take, of no mechanism or of one no signature object has, ends
    /// at its first read. So do the end of a manifest whose verdicts don't
    /// allow it and a signature object past the most, before the verifier
    /// sees it. Each ends the reading, and no reader is at the end after it.
    #[test]
    fn errors_end_the_reading() {
        let pkcs7 = &["pkcs7"][..];
        let (read, judged) = scripted(&[("pkcs7", "fail"), ("pkcs7", "good")], pkcs7, VerifyFlags::NONE);
        assert_eq!(judged, ["pkcs7:fail"]);
        let e = read.unwrap_err();
        assert_eq!((e.kind(), e.record_number()), (ErrorKind::Callback, Some(2)));
        assert_eq!(e.io_error().and_then(io::Error::raw_os_error), Some(libc::EPERM));
        let (read, _) = scripted(&[("pkcs7", "block")], pkcs7, VerifyFlags::NONE);
        let e = read.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Callback);
        assert_eq!(e.io_error().map(io::Error::kind), Some(io::ErrorKind::Other));

        for mechanisms in [&[][..], &["a\u{fffe}"], &["pkcs7", "a\0"]] {
            let (read, judged) = scripted(&[("pkcs7", "good")], mechanisms, VerifyFlags::NONE);
            let e = read.unwrap_err();
            assert_eq!(e.kind(), ErrorKind::InvalidArgument, "{:?}", mechanisms);
            assert!(judged.is_empty());
        }
        // A mechanism that comes twice counts once, and the empty one is a
        // mechanism a signature object can have.
        let (read, _) = scripted(&[("pkcs7", "bad")], &["pkcs7", "pkcs7"], VerifyFlags::NONE);
        assert_eq!(
            failure(read).2,
            "manifest record 3: no signature object of pkcs7 verified: 1 came, 1 bad"
        );
        assert_eq!(scripted(&[("", "good")], &[""], VerifyFlags::NONE).0.unwrap(), 3);

        // The 17th signature object, before the verifier sees it.
        let bad = vec![("pkcs7", "bad"); 17];
        let (read, judged) = scripted(&bad, pkcs7, VerifyFlags::NONE);
        assert_eq!(judged.len(), 16);
        assert_eq!(failure(read).0, ErrorKind::TooManySignatures);

        // The configuration closes at the first read.
        let bytes = signed(&[("pkcs7", "good")]);
        let mut reader = Reader::open_with_verifier(&bytes[..], Script::new(pkcs7));
        assert!(matches!(reader.next(), Some(Ok(Object::Root(_)))));
        let e = reader.set_verify_flags(VerifyFlags::EVERY_MECHANISM).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidArgument);
    }

    /// An empty record behind a signature object that the verifier judged
    /// verified is refused as anywhere else: the reader is not complete,
    /// and hands out no proof. The verifier took the signed part and no
    /// more. That is a record separator right in front of another one, and
    /// one followed by a newline.
    #[test]
    fn empty_records_behind_a_verified_signature() {
        let bytes = signed(&[("pkcs7", "good")]);
        let trailer = bytes.iter().rposition(|&b| b == b'\x1e').unwrap();
        for empty in [&b"\x1e"[..], b"\x1e\n"] {
            let refused = [&bytes[..trailer], empty, &bytes[trailer..]].concat();
            let (read, script) = verdict(&refused, Script::new(&["pkcs7"]), VerifyFlags::NONE);
            assert_eq!(
                failure(read),
                (
                    ErrorKind::Manifest(crate::ManifestProblem::EmptyRecord),
                    Some(3),
                    "manifest record 3: the record is empty".to_string()
                ),
                "{:?}",
                empty
            );
            assert_eq!(script.judged, ["pkcs7:good"], "{:?}", empty);
            assert_eq!(script.signed, signed_part_of(&bytes), "{:?}", empty);
        }
    }

    /// The messages of the errors name the mechanisms of the verifier,
    /// which came from the caller, escaped, and never one of the manifest,
    /// which can be anything but a NUL: one whose escape a reader decodes to
    /// ESC as well.
    #[test]
    fn messages_quote_no_manifest() {
        let terminal = "\u{1b}]0;owned\u{7}\u{1b}[2J";
        let (read, _) = scripted(&[(terminal, "good"), ("pkcs7", "bad")], &["pkcs7"], VerifyFlags::NONE);
        let message = failure(read).2;
        assert_eq!(
            message,
            "manifest record 4: no signature object of pkcs7 verified: 1 came, 1 bad"
        );
        let (read, _) = scripted(&[(terminal, "good")], &["pkcs7"], VerifyFlags::NONE);
        let message = failure(read).2;
        assert!(!message.contains('\u{1b}') && !message.contains("owned"), "{}", message);
        let (read, _) = scripted(&[(terminal, "bad")], &[terminal], VerifyFlags::NONE);
        let message = failure(read).2;
        assert_eq!(
            message,
            r"manifest record 3: no signature object of \u{1b}]0;owned\u{7}\u{1b}[2J verified: 1 came, 1 bad"
        );
    }

    /// Hands out the bytes of a manifest `step` at a time, and says before
    /// every piece that it has nothing yet, as a pipe that does not block
    /// does while its writer is slow.
    struct Hiccups<'a> {
        bytes: &'a [u8],
        step: usize,
        blocked: bool,
    }

    impl Read for Hiccups<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.blocked = !self.blocked;
            if self.blocked {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let n = self.step.min(buf.len()).min(self.bytes.len());
            buf[..n].copy_from_slice(&self.bytes[..n]);
            self.bytes = &self.bytes[n..];
            Ok(n)
        }
    }

    /// A reader of an input that would block now and then, and a reader that
    /// is fed in pieces, have their verifier judge the same signature objects
    /// in the same order, and end the manifest the same way, as a reader of
    /// all of it: the gate runs when the trailer is read, which comes only
    /// once the input ended.
    #[test]
    fn verdicts_in_pieces() {
        let would_block = |e: &Error| e.io_error().map(io::Error::kind) == Some(io::ErrorKind::WouldBlock);
        let pkcs7 = &["pkcs7"][..];
        for signatures in [
            &[
                ("pkcs7", "bad"),
                ("x-other", "good"),
                ("pkcs7", "good"),
                ("pkcs7", "bad"),
            ][..],
            &[("pkcs7", "declined"), ("pkcs7", "bad")],
            &[("x-other", "good")],
        ] {
            let bytes = signed(signatures);
            let (whole, judged) = scripted(signatures, pkcs7, VerifyFlags::NONE);
            let whole = whole.map_err(|e| e.kind());
            for step in [1, 7, 4096] {
                let hiccups = Hiccups {
                    bytes: &bytes,
                    step,
                    blocked: false,
                };
                let mut reader = Reader::open_with_verifier(hiccups, Script::new(pkcs7));
                let mut objects = 0;
                let read = loop {
                    match reader.next() {
                        Some(Ok(_)) => objects += 1,
                        Some(Err(e)) if would_block(&e) => {}
                        Some(Err(e)) => break Err(e.kind()),
                        None => break Ok(objects),
                    }
                };
                assert_eq!((read, &reader.tee_mut().judged), (whole, &judged), "{}", step);
            }
            for size in PIECES.into_iter().chain([bytes.len()]) {
                let mut reader = Reader::new_with_verifier(Script::new(pkcs7));
                let mut rest = &bytes[..];
                let mut objects = 0;
                let read = loop {
                    match reader.next() {
                        Some(Ok(_)) => objects += 1,
                        Some(Err(e)) if would_block(&e) => {
                            if rest.is_empty() {
                                reader.feed_end();
                            } else {
                                let taken = reader.feed(&rest[..size.min(rest.len())]).unwrap();
                                rest = &rest[taken..];
                            }
                        }
                        Some(Err(e)) => break Err(e.kind()),
                        None => break Ok(objects),
                    }
                };
                let script = reader.into_parts().1;
                assert_eq!((read, &script.judged), (whole, &judged), "{} at a time", size);
                // The verifier had the signed part, as a tee has it.
                assert_eq!(script.signed, signed_part_of(&bytes), "{}", size);
            }
        }
    }

    /// What a reader hands out before the end of its manifest is
    /// unverified: the root file object and the file objects, which the
    /// proof of the reader takes out, once it verified the manifest, and no
    /// proof of another reader does. The proof comes once the reader read
    /// to the end, where its verdicts held, and never from a reader
    /// without a verifier, also where it read the whole manifest. An error
    /// that ended the reading is what it fails with afterwards.
    #[test]
    fn unverified_objects() {
        let pkcs7 = &["pkcs7"][..];
        let bytes = signed(&[("pkcs7", "good")]);
        let mut reader = Reader::open_with_verifier(&bytes[..], Script::new(pkcs7));
        let invalid = ErrorKind::InvalidArgument;
        assert_eq!(reader.verified().unwrap_err().kind(), invalid);
        let Some(Ok(Object::Root(root))) = reader.next() else {
            panic!("no root file object");
        };
        assert_eq!(**root.unverified(), unordered_root());
        assert_eq!(reader.root(), Some(&root));
        let Some(Ok(Object::File(file))) = reader.next() else {
            panic!("no file object");
        };
        assert_eq!(file.unverified().name(), "a");
        // Two compare by their objects, whoever handed them out.
        let other = Reader::open(&bytes[..]).nth(1).unwrap().unwrap();
        assert_eq!(other, Object::File(file.clone()));
        assert_eq!(reader.verified().unwrap_err().kind(), invalid);
        assert!(matches!(reader.next(), Some(Ok(Object::Signature(_)))));
        assert_eq!(reader.verified().unwrap_err().kind(), invalid);
        assert!(reader.next().is_none());
        let proof = reader.verified().unwrap();
        assert_eq!(file.clone().into_verified(&proof).unwrap().name(), "a");
        assert_eq!(*root.clone().into_verified(&proof).unwrap(), unordered_root());
        assert_eq!(
            *reader.root().unwrap().clone().into_verified(&proof).unwrap(),
            unordered_root()
        );
        // The proof of another reader of the same bytes says nothing about
        // them.
        let mut another = Reader::open_with_verifier(&bytes[..], Script::new(pkcs7));
        another.by_ref().for_each(drop);
        let elsewhere = another.verified().unwrap();
        let e = file.into_verified(&elsewhere).unwrap_err();
        assert_eq!(e.error().kind(), invalid);
        // The object comes back, as unverified as it was.
        let file = e.into_inner();
        assert_eq!(file.clone().into_verified(&proof).unwrap().name(), "a");
        assert_eq!(Error::from(file.into_verified(&elsewhere).unwrap_err()).kind(), invalid);
        assert_eq!(root.into_verified(&elsewhere).unwrap_err().into_error().kind(), invalid);
        // They hash as their objects do, as they compare, whoever handed
        // them out.
        let hash = |object: &Unverified<&str>| {
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            object.hash(&mut hasher);
            hasher.finish()
        };
        let (one, two) = (Unverified::new("a", 1), Unverified::new("a", 2));
        assert!(one == two && hash(&one) == hash(&two));

        // A reader without a verifier verifies nothing, also where it read
        // the whole manifest.
        let mut reader = Reader::open(&bytes[..]);
        reader.by_ref().for_each(drop);
        assert!(reader.is_at_end());
        assert_eq!(reader.verified().unwrap_err().kind(), ErrorKind::NotVerified);
        // A fed reader whose input can still come didn't read to the end.
        let mut reader = Reader::new_with_verifier(Script::new(pkcs7));
        assert!(reader.feed(&bytes).unwrap() > 0);
        while let Some(Ok(_)) = reader.next() {}
        assert_eq!(reader.verified().unwrap_err().kind(), invalid);
        // An error ends it.
        let refused = signed(&[("pkcs7", "bad")]);
        let mut reader = Reader::open_with_verifier(&refused[..], Script::new(pkcs7));
        reader.by_ref().for_each(drop);
        assert_eq!(reader.verified().unwrap_err().kind(), ErrorKind::Ended);
    }

    /// What a reader came to: the error that ended it, if one did, whether
    /// it is at the end, the kind of the error of [`Reader::verified`], where
    /// that fails, how many errors of the kind WouldBlock it returned,
    /// which end nothing.
    #[derive(Debug)]
    struct Seen {
        error: Option<Error>,
        at_end: bool,
        unverified: Option<ErrorKind>,
        blocks: u64,
    }

    /// Hands out the bytes of a manifest as a reader asks for them, or in
    /// pieces of up to `largest` bytes, and where `blocks` says so, has
    /// nothing now and then, also at its end, as a pipe that doesn't block,
    /// and counts how often.
    struct Unsteady<'a> {
        bytes: &'a [u8],
        random: Random,
        largest: Option<u64>,
        blocks: bool,
        blocked: u64,
    }

    impl Read for Unsteady<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.blocks && self.random.below(3) == 0 {
                self.blocked += 1;
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let piece = match self.largest {
                Some(largest) => 1 + self.random.below(largest) as usize,
                None => buf.len(),
            };
            let piece = piece.min(buf.len()).min(self.bytes.len());
            buf[..piece].copy_from_slice(&self.bytes[..piece]);
            self.bytes = &self.bytes[piece..];
            Ok(piece)
        }
    }

    /// Reads with `reader`, of the seeded case `case`, to the end or to the
    /// error that ends it, and calls `more` for each error of the kind
    /// WouldBlock, to feed a reader that its caller feeds. Returns what it
    /// came to, and the parts of the reader.
    fn read_case<R: Read>(
        case: &Case,
        mut reader: Reader<R, Script>,
        more: &mut dyn FnMut(&mut Reader<R, Script>),
    ) -> (Seen, R, Script) {
        reader.set_verify_flags(case.flags).unwrap();
        if let Some(max) = case.max {
            reader.set_max_signatures(max).unwrap();
        }
        let mut blocks = 0;
        let error = loop {
            match reader.next() {
                Some(Err(e)) if e.io_error().map(io::Error::kind) == Some(io::ErrorKind::WouldBlock) => {
                    blocks += 1;
                    more(&mut reader);
                }
                Some(Err(e)) => break Some(e),
                Some(Ok(_)) => {}
                None => break None,
            }
        };
        assert!(reader.next().is_none());
        let seen = Seen {
            error,
            at_end: reader.is_at_end(),
            unverified: reader.verified().err().map(|e| e.kind()),
            blocks,
        };
        let (input, script) = reader.into_parts();
        (seen, input, script)
    }

    /// Readers of manifests that seeds make up, see crate::seeded, with
    /// configurations and inputs that the seeds make up as well, come to
    /// what the model of the gate says from the script alone: the end only
    /// where the cap was kept and the verdicts allow it, with the proof of
    /// verification where the reader has a verifier, and else the error of
    /// the model, which counts what came and the verdicts as the gate does.
    /// None of those is one of the kind WouldBlock: the reader returns each
    /// of those of its input, and makes none itself. The verifier judges
    /// exactly the signature objects the model says. The tee takes the
    /// signed part whole. A manifest cut in front of the brace that closes
    /// its trailer never ends, also where its verdicts would allow it, and
    /// is judged up to where it is cut at most. A few thousand cases run,
    /// which come to every end the gate has, and UAPI16_FUZZ_ITERATIONS
    /// makes them as many as it says.
    #[test]
    fn seeded_gates() {
        let iterations = match std::env::var("UAPI16_FUZZ_ITERATIONS") {
            Ok(iterations) => iterations.parse().expect("UAPI16_FUZZ_ITERATIONS is a number"),
            Err(_) => 4000,
        };
        let mut seeds = Random::new(0x7561_7069_3136);
        let mut ends = Vec::new();
        for _ in 0..iterations {
            let seed = seeds.next();
            let mut random = Random::new(seed);
            let case = Case::random(&mut random);
            let Manifest {
                bytes,
                signed_part,
                first_signature,
                brace,
            } = case.manifest(&mut random);
            let model = case.model();
            let cut = match random.below(4) {
                0 => random.below(brace as u64 + 1) as usize,
                _ => bytes.len(),
            };
            let input = &bytes[..cut];
            let at = format!("seed {:#x}, cut to {} of {} bytes: {:?}", seed, cut, bytes.len(), case);
            let (seen, script, blocked) = match case.input {
                Input::Whole | Input::Pieces { .. } => {
                    let (largest, blocks) = match case.input {
                        Input::Pieces { largest, blocks } => (Some(largest), blocks),
                        _ => (None, false),
                    };
                    let input = Unsteady {
                        bytes: input,
                        random: Random::new(random.next()),
                        largest,
                        blocks,
                        blocked: 0,
                    };
                    let reader = match case.judging {
                        Judging::Callback => Reader::open_with_verifier(input, Script::new(case.mechanisms)),
                        Judging::Unjudged => Reader::open_with_tee(input, Script::new(&[])),
                    };
                    let none = &mut |_: &mut Reader<Unsteady, Script>| {};
                    let (seen, input, script) = read_case(&case, reader, none);
                    (seen, script, Some(input.blocked))
                }
                Input::Fed { largest } => {
                    let reader = match case.judging {
                        Judging::Callback => Reader::new_with_verifier(Script::new(case.mechanisms)),
                        Judging::Unjudged => Reader::new_with_tee(Script::new(&[])),
                    };
                    let (mut rest, mut pieces, mut ended) = (input, Random::new(random.next()), false);
                    let mut more = |reader: &mut Reader<Fed, Script>| {
                        // Once the input ended, the reader has all it gets.
                        assert!(!ended, "{}: fed all of it, the reader wants more", at);
                        if rest.is_empty() {
                            reader.feed_end();
                            ended = true;
                            return;
                        }
                        let piece = (1 + pieces.below(largest) as usize).min(rest.len());
                        let taken = reader.feed(&rest[..piece]).unwrap();
                        assert!(taken > 0, "{}: the reader took none of {} bytes", at, piece);
                        rest = &rest[taken..];
                    };
                    let (seen, _, script) = read_case(&case, reader, &mut more);
                    (seen, script, None)
                }
            };
            let kind = seen.error.as_ref().map(Error::kind);
            if let Some(blocked) = blocked {
                assert_eq!(seen.blocks, blocked, "{}: {:?}", at, seen);
            }
            if cut < bytes.len() {
                // An error ends it, and not the one of a trailer.
                assert!(
                    !seen.at_end && seen.unverified == Some(ErrorKind::Ended),
                    "{}: {:?}",
                    at,
                    seen
                );
                assert!(
                    !matches!(kind, None | Some(ErrorKind::Unsigned | ErrorKind::NotVerified)),
                    "{}: {:?}",
                    at,
                    seen
                );
                if matches!(kind, Some(ErrorKind::TooManySignatures | ErrorKind::Callback)) {
                    assert_eq!(kind, model.kind, "{}: {:?}", at, seen);
                }
                assert!(model.judged.starts_with(&script.judged), "{}: {:?}", at, script.judged);
                // The tee takes the bytes in their order, each once. Where
                // the cut leaves nothing but whitespace behind a record
                // separator, the tee takes that whitespace as well: no
                // record separator follows it, so it is no empty record.
                // Once the text of the first signature object is whole, it
                // takes the signed part and no more.
                assert!(input.starts_with(&script.signed), "{}", at);
                if first_signature.is_some_and(|end| cut >= end) {
                    assert_eq!(script.signed, &bytes[..signed_part], "{}", at);
                }
                continue;
            }
            assert_eq!(kind, model.kind, "{}: {:?}", at, seen);
            if let Some(message) = &model.message {
                let error_message = seen.error.as_ref().unwrap().to_string();
                assert!(
                    error_message.ends_with(message),
                    "{}: {:?} is not {:?}",
                    at,
                    error_message,
                    message
                );
            }
            assert_eq!(script.judged, model.judged, "{}", at);
            assert_eq!(script.signed, &bytes[..signed_part], "{}", at);
            assert_eq!(seen.at_end, kind.is_none(), "{}: {:?}", at, seen);
            let unverified = match (kind, case.judging) {
                (Some(_), _) => Some(ErrorKind::Ended),
                (None, Judging::Unjudged) => Some(ErrorKind::NotVerified),
                (None, Judging::Callback) => None,
            };
            assert_eq!(seen.unverified, unverified, "{}: {:?}", at, seen);
            if !ends.contains(&kind) {
                ends.push(kind);
            }
        }
        // The cases come to every end there is.
        if iterations >= 4000 {
            for kind in [
                None,
                Some(ErrorKind::Unsigned),
                Some(ErrorKind::NotVerified),
                Some(ErrorKind::TooManySignatures),
                Some(ErrorKind::Callback),
            ] {
                assert!(ends.contains(&kind), "{:?}", kind);
            }
        }
    }
}
