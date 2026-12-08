// SPDX-License-Identifier: LGPL-2.1-or-later
//! Verifying the signatures of a manifest, as check does with --verify.
//!
//! Each certificate is trusted on its own, as systemd and erofs-utils
//! trust the certificates of manifests: no chain of certificates, and no
//! time of validity of a certificate. The manifest has its own.

use std::io::{self, Write};
use std::path::PathBuf;

use uapi16::SignatureObject;

use crate::failure::Failure;
use crate::keys;
use crate::pkcs7::{self, Pkcs7Verifier};

/// A mechanism of signatures that check verifies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mechanism {
    Pkcs7,
}

impl Mechanism {
    /// The mechanism of the name `name`, which the field `mechanism` of a
    /// signature object has, if it is one of them.
    fn from_name(name: &str) -> Option<Mechanism> {
        match name {
            pkcs7::MECHANISM => Some(Mechanism::Pkcs7),
            _ => None,
        }
    }
}

/// The most signatures of a mechanism that are tried, as erofs-utils has
/// it for pkcs7. A manifest has a signature for each signer, and a flood
/// of them takes no longer than this. Those whose key field names none of
/// the keys don't count.
const MAX_TRIED: u32 = 16;

/// What verifies the signatures of the mechanisms that it has keys for.
pub(crate) trait Verify {
    /// Whether it has keys of the mechanism `mechanism`.
    fn has(&self, mechanism: Mechanism) -> bool;

    /// Whether `key`, the key field of a signature of `mechanism`, which
    /// isn't empty, names one of its keys.
    fn names_ours(&self, mechanism: Mechanism, key: &[u8]) -> bool;

    /// Whether `signature`, of the mechanism `mechanism`, verifies. Fails
    /// for what keeps it from verifying any signature.
    fn verify(&mut self, mechanism: Mechanism, signature: &SignatureObject) -> Result<bool, Failure>;
}

/// The signatures of a manifest, and whether one of them verified.
#[derive(Debug, Default)]
pub(crate) struct Tally {
    /// How many signature objects there are.
    signatures: u64,
    /// How many of them are of a mechanism with keys.
    ours: u64,
    /// How many of those were tried, by mechanism.
    tried: [u32; 1],
    verified: bool,
    /// The first mechanism without keys that can go into a message.
    other: Option<String>,
}

impl Tally {
    /// Counts the signature object `signature`, and tries it with
    /// `verifiers`, unless one verified before. A signature whose key
    /// field names none of the keys isn't tried, and neither is one past
    /// the first [`MAX_TRIED`] of its mechanism. Fails where `verifiers`
    /// can't try it.
    pub(crate) fn count(&mut self, verifiers: &mut impl Verify, signature: &SignatureObject) -> Result<(), Failure> {
        self.signatures += 1;
        let mechanism = Mechanism::from_name(signature.mechanism());
        let Some(mechanism) = mechanism.filter(|&mechanism| verifiers.has(mechanism)) else {
            if self.other.is_none() && is_printable(signature.mechanism()) {
                self.other = Some(signature.mechanism().to_string());
            }
            return Ok(());
        };
        self.ours += 1;
        if self.verified {
            return Ok(());
        }
        // An empty key names no key, as for systemd.
        if let Some(key) = signature.key().filter(|key| !key.is_empty()) {
            if !verifiers.names_ours(mechanism, key) {
                return Ok(());
            }
        }
        let tried = &mut self.tried[mechanism as usize];
        if *tried == MAX_TRIED {
            return Ok(());
        }
        *tried += 1;
        self.verified = verifiers.verify(mechanism, signature)?;
        Ok(())
    }

    /// Fails unless a signature verified, and says why: the manifest has
    /// none, or none of the mechanisms `wanted`, or none of them verifies
    /// against the keys `against`, with the reason `why` where there is one.
    pub(crate) fn verdict(&self, wanted: &str, against: &str, why: Option<&str>) -> Result<(), String> {
        if self.verified {
            Ok(())
        } else if self.signatures == 0 {
            Err("not signed".to_string())
        } else if self.ours == 0 {
            let other = self.other.as_deref().unwrap_or("signatures of other mechanisms");
            Err(format!("no {} signature, only {}", wanted, other))
        } else {
            let why = why.map_or_else(String::new, |why| format!(" ({})", why));
            Err(format!(
                "no {} signature verifies against the keys of {}{}",
                wanted, against, why
            ))
        }
    }
}

/// Whether the mechanism `mechanism` of a signature, which the manifest
/// says, can go into a message as it is: short, and printable ASCII.
fn is_printable(mechanism: &str) -> bool {
    mechanism.len() < 32 && mechanism.bytes().all(|byte| byte.is_ascii_graphic() || byte == b' ')
}

/// The verifiers of the keys that --verify names. What is written to them
/// is the signed part, which goes to each of them.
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

    /// Why the signatures they tried may not have verified even where they
    /// are good, as a message says it, if there is such a reason.
    pub(crate) fn why_unverified(&self) -> Option<&'static str> {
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

impl Verify for Verifiers {
    fn has(&self, mechanism: Mechanism) -> bool {
        match mechanism {
            Mechanism::Pkcs7 => self.pkcs7.is_some(),
        }
    }

    fn names_ours(&self, mechanism: Mechanism, key: &[u8]) -> bool {
        match mechanism {
            Mechanism::Pkcs7 => self.pkcs7.as_ref().is_some_and(|pkcs7| pkcs7.names_ours(key)),
        }
    }

    fn verify(&mut self, mechanism: Mechanism, signature: &SignatureObject) -> Result<bool, Failure> {
        match mechanism {
            Mechanism::Pkcs7 => Ok(self.pkcs7.as_mut().is_some_and(|pkcs7| pkcs7.verify(signature))),
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Verifies the signatures whose data is `good` of the mechanisms
    /// `mechanisms`, whose keys are `keys`, and says which it tried.
    #[derive(Default)]
    struct Fake {
        mechanisms: Vec<Mechanism>,
        keys: Vec<Vec<u8>>,
        tried: Vec<Vec<u8>>,
        fail: bool,
    }

    impl Verify for Fake {
        fn has(&self, mechanism: Mechanism) -> bool {
            self.mechanisms.contains(&mechanism)
        }

        fn names_ours(&self, _: Mechanism, key: &[u8]) -> bool {
            self.keys.iter().any(|ours| ours[..] == *key)
        }

        fn verify(&mut self, _: Mechanism, signature: &SignatureObject) -> Result<bool, Failure> {
            if self.fail {
                return Err(Failure::Message("can't".to_string()));
            }
            let data = signature.data().unwrap_or_default().to_vec();
            self.tried.push(data.clone());
            Ok(data == b"good")
        }
    }

    /// A signature object of `mechanism`, with the key field `key` and the
    /// data `data`.
    fn signature(mechanism: &str, key: Option<&[u8]>, data: &[u8]) -> SignatureObject {
        let mut signature = SignatureObject::new(mechanism);
        signature.set_key(key.map(<[u8]>::to_vec));
        signature.set_data(Some(data.to_vec()));
        signature
    }

    /// The tally of `signatures`, with `fake`.
    fn tally(fake: &mut Fake, signatures: &[SignatureObject]) -> Tally {
        let mut tally = Tally::default();
        for signature in signatures {
            tally.count(fake, signature).unwrap();
        }
        tally
    }

    fn pkcs7() -> Fake {
        Fake {
            mechanisms: vec![Mechanism::Pkcs7],
            keys: vec![b"ours".to_vec()],
            ..Fake::default()
        }
    }

    #[test]
    fn verdicts() {
        let verdict = |tally: Tally| tally.verdict("pkcs7", "a.pem", None);
        assert_eq!(verdict(tally(&mut pkcs7(), &[])), Err("not signed".to_string()));
        let good = signature("pkcs7", None, b"good");
        let bad = signature("pkcs7", None, b"bad");
        assert_eq!(verdict(tally(&mut pkcs7(), std::slice::from_ref(&good))), Ok(()));
        assert_eq!(verdict(tally(&mut pkcs7(), &[bad.clone(), good.clone()])), Ok(()));
        assert_eq!(
            verdict(tally(&mut pkcs7(), std::slice::from_ref(&bad))),
            Err("no pkcs7 signature verifies against the keys of a.pem".to_string())
        );
        // A reason why none verified, which only that message has.
        let why = |tally: Tally| tally.verdict("pkcs7", "a.pem", Some("a reason"));
        assert_eq!(
            why(tally(&mut pkcs7(), std::slice::from_ref(&bad))),
            Err("no pkcs7 signature verifies against the keys of a.pem (a reason)".to_string())
        );
        assert_eq!(why(tally(&mut pkcs7(), &[])), Err("not signed".to_string()));
        assert_eq!(why(tally(&mut pkcs7(), &[bad.clone(), good.clone()])), Ok(()));
        // Mechanisms without keys.
        let openpgp = signature("openpgp", None, b"good");
        assert_eq!(
            verdict(tally(&mut pkcs7(), std::slice::from_ref(&openpgp))),
            Err("no pkcs7 signature, only openpgp".to_string())
        );
        assert_eq!(verdict(tally(&mut pkcs7(), &[openpgp, good.clone()])), Ok(()));
        // The name is exact.
        let upper = signature("PKCS7", None, b"good");
        assert_eq!(
            verdict(tally(&mut pkcs7(), &[upper])),
            Err("no pkcs7 signature, only PKCS7".to_string())
        );
        // A name that can't go into a message as it is, and the first that
        // can.
        for name in ["\x1b]0;owned\x07\x1b[2J", "\u{e9}", &"a".repeat(32)] {
            let escaped = signature(name, None, b"good");
            assert_eq!(
                verdict(tally(&mut pkcs7(), std::slice::from_ref(&escaped))),
                Err("no pkcs7 signature, only signatures of other mechanisms".to_string()),
                "{:?}",
                name
            );
            let named = signature("x509 v2", None, b"good");
            assert_eq!(
                verdict(tally(&mut pkcs7(), &[escaped, named])),
                Err("no pkcs7 signature, only x509 v2".to_string())
            );
        }
    }

    #[test]
    fn what_is_tried() {
        let good = signature("pkcs7", None, b"good");
        let bad = signature("pkcs7", None, b"bad");
        // The first that verifies ends the trying.
        let mut fake = pkcs7();
        tally(&mut fake, &[bad.clone(), good.clone(), bad.clone(), good.clone()]);
        assert_eq!(fake.tried, [b"bad".to_vec(), b"good".to_vec()]);
        // Sixteen are tried, and the seventeenth isn't.
        let mut fake = pkcs7();
        let mut signatures = vec![bad.clone(); 15];
        signatures.push(good.clone());
        assert!(tally(&mut fake, &signatures).verified);
        signatures.insert(0, bad.clone());
        let mut fake = pkcs7();
        let counted = tally(&mut fake, &signatures);
        assert!(!counted.verified);
        assert_eq!(fake.tried.len(), 16);
        // A key that names none of ours isn't tried, and doesn't count, an
        // empty one names no key.
        let elsewhere = signature("pkcs7", Some(b"theirs"), b"good");
        let ours = signature("pkcs7", Some(b"ours"), b"good");
        let empty = signature("pkcs7", Some(b""), b"good");
        let mut fake = pkcs7();
        assert!(!tally(&mut fake, std::slice::from_ref(&elsewhere)).verified);
        assert!(fake.tried.is_empty());
        let mut fake = pkcs7();
        assert!(tally(&mut fake, &[ours]).verified);
        let mut fake = pkcs7();
        assert!(tally(&mut fake, &[empty]).verified);
        let mut fake = pkcs7();
        let mut signatures = vec![elsewhere; 40];
        signatures.extend(vec![bad.clone(); 15]);
        signatures.push(good.clone());
        assert!(tally(&mut fake, &signatures).verified);
        assert_eq!(fake.tried.len(), 16);
        // A verifier that fails fails the count.
        let mut fake = Fake { fail: true, ..pkcs7() };
        assert!(Tally::default().count(&mut fake, &good).is_err());
    }
}
