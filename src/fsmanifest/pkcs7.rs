// SPDX-License-Identifier: LGPL-2.1-or-later
//! pkcs7 signatures: SignedData of CMS in DER, detached and over data,
//! with the SHA-256 of the certificate of the key in the key field. That is
//! how systemd makes them, and how systemd and erofs-utils verify them.

use std::ffi::c_ulong;
use std::io::{self, Write};
use std::path::Path;

use uapi16::SignatureObject;

use crate::failure::Failure;
use crate::keys;
use crate::libcrypto::{Certificate, Cms, CmsSigner, Digest, Digests, KeyType, Libcrypto, PrivateKey, OPENSSL_3_5};

/// The mechanism of pkcs7 signatures.
pub(crate) const MECHANISM: &str = "pkcs7";

/// The most signers a pkcs7 signature may have and still be tried, as for
/// erofs-utils. A signature of a manifest has one signer, and one with
/// thousands would take seconds to try.
const MAX_SIGNERS: usize = 8;

/// libcrypto, loaded.
fn libcrypto() -> Result<&'static Libcrypto, Failure> {
    Libcrypto::get().map_err(Failure::Libcrypto)
}

/// Makes a pkcs7 signature of what is written to it.
pub(crate) struct Pkcs7Signer {
    signer: CmsSigner,
    /// The SHA-256 of the certificate.
    key: [u8; 32],
}

impl Pkcs7Signer {
    /// A signer with the private key in the PEM file `private_key` and the
    /// certificate in `pem`, which the PEM file `certificate` held, as
    /// [`keys::read`] read it, and which is one that systemd and erofs-utils
    /// take, so its signatures verify there.
    pub(crate) fn new(private_key: &Path, certificate: &Path, pem: &[u8]) -> Result<Pkcs7Signer, Failure> {
        let lib = libcrypto()?;
        let mut certificates = Certificate::read_all(lib, pem).map_err(|problem| Failure::key(certificate, problem))?;
        let cert = match (certificates.pop(), certificates.len()) {
            (Some(cert), 0) => cert,
            (Some(_), _) => return Err(Failure::key(certificate, "more than one certificate in PEM")),
            (None, _) => return Err(Failure::key(certificate, "no certificate in PEM")),
        };
        if let Some(problem) = cert.problem() {
            return Err(Failure::key(certificate, format!("the certificate {}", problem)));
        }
        // The key has the type of the certificate, so an Ed25519 key that
        // libcrypto can't sign with is refused before it is read, which may
        // ask for its passphrase.
        if cert.has_ed25519_key() {
            digest_and_attributes(KeyType::Ed25519, lib.version_number())
                .map_err(|problem| Failure::key(certificate, format!("the certificate has {}", problem)))?;
        }
        let sha256 = cert.sha256().map_err(|problem| Failure::key(certificate, problem))?;
        let pem = keys::read(private_key)?;
        let key = PrivateKey::read(lib, &pem, || keys::ask_passphrase(private_key))
            .map_err(|problem| Failure::key(private_key, problem))?;
        // libcrypto signs with keys of other types, such as RSA-PSS, whose
        // SignerInfo says rsaEncryption, and SM2, which signs SM3, and no
        // verifier takes what it makes.
        let Some(key_type) = key.key_type() else {
            let which = key
                .type_name()
                .map_or_else(|| "another type".to_string(), |name| format!("the type {}", name));
            return Err(Failure::key(
                private_key,
                format!(
                    "a key of {}, and pkcs7 signs with RSA, EC, Ed25519, ML-DSA and SLH-DSA keys",
                    which
                ),
            ));
        };
        let (digest, attributes) = digest_and_attributes(key_type, lib.version_number())
            .map_err(|problem| Failure::key(private_key, problem))?;
        let signer = CmsSigner::new(lib, &cert, &key, digest, attributes).map_err(|problem| {
            Failure::Message(format!(
                "{} and {}: {}",
                private_key.display(),
                certificate.display(),
                problem
            ))
        })?;
        Ok(Pkcs7Signer { signer, key: sha256 })
    }

    /// The signature object of the signature over what was written.
    pub(crate) fn finish(self) -> Result<SignatureObject, Failure> {
        let der = self.signer.finish().map_err(Failure::Message)?;
        let mut signature = SignatureObject::new(MECHANISM);
        signature.set_key(Some(self.key.to_vec()));
        signature.set_data(Some(der));
        Ok(signature)
    }
}

impl Write for Pkcs7Signer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.signer.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The digests in the order of their strength, the weakest first, which
/// [`digests()`] hands out parts of.
static BY_STRENGTH: [Digest; 3] = Digest::ALL;

/// The digests that a pkcs7 signature by a key of the type `key_type` may
/// be over, the one fsmanifest signs with first. The signer and the
/// verifier both take them from here, so a signature that fsmanifest makes
/// is one that it verifies. Empty for a key that pkcs7 can't sign with.
///
/// A key that takes no digest itself signs signed attributes, which carry
/// the digest. For such a key fsmanifest takes one digest alone, so that
/// the signer, the verifier and the ports of systemd and erofs-utils agree
/// on one: SHA-512 for Ed25519, which RFC 8419 requires, SHA-512 for every
/// parameter set of ML-DSA, the digest that RFC 9882 makes mandatory to
/// implement, and for SLH-DSA the one that RFC 9814 4 makes mandatory to
/// implement for its set, SHA-256 for the sets of SHA-2 of 128 bits and
/// SHA-512 for those of 192 and 256 bits. RFC 9882 and RFC 9814 take other
/// digests with enough output as well, which fsmanifest doesn't. RFC 8419
/// requires SHAKE256 for Ed448, and RFC 9814 makes SHAKE128 or SHAKE256
/// mandatory to implement for the sets of SLH-DSA of SHAKE, which systemd
/// doesn't take.
///
/// An RSA or an EC key signs a digest, which may be no weaker than the key
/// by the security strengths of NIST SP 800-57 Part 1: the digest's half
/// of its size in bits is no less than the strength of the key. That of an
/// RSA key goes by the size of its modulus, see [`rsa_strength()`], and
/// libcrypto rates that of an EC key in the same steps, see
/// [`KeyType::Ec`]. fsmanifest signs the weakest of them, the one that
/// matches the key.
///
/// A key of any other type, such as one of RSA-PSS, DSA or SM2, takes no
/// digest.
pub(crate) fn digests(key_type: KeyType) -> &'static [Digest] {
    match key_type {
        KeyType::Ed25519 | KeyType::MlDsa => only(Digest::Sha512),
        KeyType::SlhDsaSha2(digest) => only(digest),
        KeyType::Rsa(bits) => no_weaker_than(rsa_strength(bits)),
        KeyType::Ec(strength) => no_weaker_than(strength),
        KeyType::Ed448 | KeyType::SlhDsaShake => &[],
    }
}

/// The digest `digest` alone.
fn only(digest: Digest) -> &'static [Digest] {
    let at = BY_STRENGTH.iter().position(|&other| other == digest).unwrap_or(0);
    &BY_STRENGTH[at..=at]
}

/// The digests whose strength is `strength` bits or more.
fn no_weaker_than(strength: u32) -> &'static [Digest] {
    let first = BY_STRENGTH.iter().position(|digest| digest.strength() >= strength);
    &BY_STRENGTH[first.unwrap_or(BY_STRENGTH.len())..]
}

/// The security strength in bits of an RSA key whose modulus has `bits`
/// bits, in the steps of NIST SP 800-57 Part 1: 112 below 3072 bits, 128
/// from 3072, 192 from 7680 and 256 from 15360. A key below 2048 bits has
/// less, which no certificate that fsmanifest takes has. libcrypto's
/// security bits of RSA go in no steps: they put 4096 bits at 152, which
/// SHA-256 would not be strong enough for.
fn rsa_strength(bits: u32) -> u32 {
    match bits {
        15360.. => 256,
        7680.. => 192,
        3072.. => 128,
        _ => 112,
    }
}

/// What pkcs7 signs with a key of the type `key_type`, where libcrypto is
/// of the version `version` as OpenSSL_version_num() counts them: the
/// digest of the content, the first one of [`digests()`], and whether it
/// signs signed attributes, which carry the digest then. Or why it doesn't
/// sign with such a key.
fn digest_and_attributes(key_type: KeyType, version: c_ulong) -> Result<(Digest, bool), &'static str> {
    // As systemd signs. Without signed attributes the signature is over the
    // digest of the content. That keeps it small, and the same for the same
    // content where the algorithm is deterministic. EdDSA signs the whole of
    // what it signs at once, and can't take it in pieces. So RFC 8419 has
    // signed attributes for it, which carry the digest. ML-DSA and SLH-DSA
    // sign the whole of it as well, and RFC 9882 and RFC 9814 have signed
    // attributes for them.
    let refused = match key_type {
        KeyType::Ed448 => Some("an Ed448 key, which pkcs7 can't sign with"),
        KeyType::SlhDsaShake => Some("an SLH-DSA-SHAKE key, which pkcs7 can't sign with"),
        // OpenSSL before 3.5 can't sign with EdDSA in CMS. 3.1 to 3.4 refuse
        // it in CMS_add1_signer(). 3.0 refuses it once all of the content
        // went through, as it signs the signed attributes with the digest
        // then, which EdDSA doesn't take.
        KeyType::Ed25519 if version < OPENSSL_3_5 => Some("an Ed25519 key, which needs OpenSSL 3.5 or later"),
        // OpenSSL has ML-DSA and SLH-DSA from 3.5 on, and its CMS signs with
        // keys that take no digest from then on. A provider can bring the
        // keys to an earlier one, whose CMS can't.
        KeyType::MlDsa if version < OPENSSL_3_5 => Some("an ML-DSA key, which needs OpenSSL 3.5 or later"),
        KeyType::SlhDsaSha2(_) if version < OPENSSL_3_5 => Some("an SLH-DSA key, which needs OpenSSL 3.5 or later"),
        _ => None,
    };
    let attributes = !matches!(key_type, KeyType::Rsa(_) | KeyType::Ec(_));
    match (refused, digests(key_type).first()) {
        (None, Some(&digest)) => Ok((digest, attributes)),
        (Some(refused), _) => Err(refused),
        (None, None) => Err("a key that pkcs7 can't sign with"),
    }
}

/// A certificate that pkcs7 signatures are verified with.
pub(crate) struct Trusted {
    certificate: Certificate,
    /// Its SHA-256, which the key field of its signatures has.
    sha256: [u8; 32],
    /// Whether its key is one of Ed25519.
    ed25519: bool,
    /// The digests that a signature of its key may be over, see
    /// [`digests()`]: none for a key of a type that takes none.
    digests: &'static [Digest],
    /// The name of the type of its key, for a message.
    type_name: Option<String>,
}

/// The certificates in the PEM `pem` of the file `path`: at least one, and
/// each one that systemd and erofs-utils take. A file with one that they
/// don't take is refused as a whole.
pub(crate) fn certificates(path: &Path, pem: &[u8]) -> Result<Vec<Trusted>, Failure> {
    let lib = libcrypto()?;
    let certificates = Certificate::read_all(lib, pem).map_err(|problem| Failure::key(path, problem))?;
    if certificates.is_empty() {
        return Err(Failure::key(path, "no certificate in PEM"));
    }
    let mut trusted = Vec::with_capacity(certificates.len());
    for (number, certificate) in certificates.into_iter().enumerate() {
        if let Some(problem) = certificate.problem() {
            return Err(Failure::key(path, format!("certificate {} {}", number + 1, problem)));
        }
        let sha256 = certificate.sha256().map_err(|problem| Failure::key(path, problem))?;
        let ed25519 = certificate.has_ed25519_key();
        // A certificate of a key that takes no digest is taken all the
        // same, as before there were digests of keys, and no signature of
        // its key verifies.
        let digests = certificate.key_type().map_or(&[][..], digests);
        let type_name = certificate.key_type_name();
        trusted.push(Trusted {
            certificate,
            sha256,
            ed25519,
            digests,
            type_name,
        });
    }
    Ok(trusted)
}

/// Verifies pkcs7 signatures of what is written to it against
/// certificates. Each certificate is trusted on its own: no chain, no
/// time of validity, as for systemd and erofs-utils.
pub(crate) struct Pkcs7Verifier {
    lib: &'static Libcrypto,
    certificates: Vec<Trusted>,
    digests: Digests,
    /// Whether a signature of Ed25519 was tried with a certificate of an
    /// Ed25519 key.
    tried_ed25519: bool,
    /// The digest of the first signature that its key made and that is
    /// over a digest the key doesn't take, if one was found.
    outside: Option<Digest>,
    /// The name of the type of the first key that a signature was tried
    /// with and that takes no digest, if one was tried, and "unknown" for
    /// one without a name.
    no_digest: Option<String>,
}

impl Pkcs7Verifier {
    pub(crate) fn new(certificates: Vec<Trusted>) -> Result<Pkcs7Verifier, Failure> {
        let lib = libcrypto()?;
        let digests = Digests::new(lib).map_err(Failure::Message)?;
        Ok(Pkcs7Verifier {
            lib,
            certificates,
            digests,
            tried_ed25519: false,
            outside: None,
            no_digest: None,
        })
    }

    /// Whether `key`, the key field of a signature, which isn't empty,
    /// names one of the certificates.
    pub(crate) fn names_ours(&self, key: &[u8]) -> bool {
        self.certificates.iter().any(|trusted| trusted.sha256[..] == *key)
    }

    /// Why the signatures it tried did not verify, where it knows: one of
    /// them is over a digest that its key doesn't take, one was tried with
    /// a key of a type that takes no digest, or, where they may be good,
    /// libcrypto is one before OpenSSL 3.5, which can't verify those of
    /// Ed25519.
    pub(crate) fn why_unverified(&self) -> Option<String> {
        if let Some(digest) = self.outside {
            return Some(format!(
                "a signature is over {}, which its key doesn't take",
                digest.name()
            ));
        }
        if let Some(name) = &self.no_digest {
            return Some(format!(
                "a key of the type {} takes no digest that pkcs7 verifies",
                name
            ));
        }
        let ed25519 = self.tried_ed25519 && self.lib.version_number() < OPENSSL_3_5;
        ed25519.then(|| "Ed25519 needs OpenSSL 3.5 or later".to_string())
    }

    /// Whether `signature`, a pkcs7 signature, is one over what was written
    /// by the key of one of the certificates, the one its key field names
    /// where it names one, and over a digest that the key takes, see
    /// [`digests()`]. A signature of more signers than [`MAX_SIGNERS`] is
    /// not tried.
    pub(crate) fn verify(&mut self, signature: &SignatureObject) -> bool {
        let verified = self.try_signers(signature);
        self.lib.clear_errors();
        verified
    }

    fn try_signers(&mut self, signature: &SignatureObject) -> bool {
        let Some(der) = signature.data() else {
            return false;
        };
        // An empty key names no key, as for systemd.
        let key = signature.key().filter(|key| !key.is_empty());
        let Some((mut cms, taken)) = Cms::parse(self.lib, der) else {
            return false;
        };
        // Nothing behind it, and nothing that libcrypto doesn't write back
        // byte for byte. That keeps out BER wherever libcrypto decodes it.
        // And a SignedData that is detached, over data.
        if taken != der.len()
            || cms.to_der().ok().as_deref() != Some(der)
            || !cms.is_signed_data()
            || !cms.is_over_data()
            || !cms.is_detached()
        {
            return false;
        }
        let signers = cms.signers();
        if signers > MAX_SIGNERS {
            return false;
        }
        for index in 0..signers {
            let Some(mut signer) = cms.signer(index) else {
                continue;
            };
            // With signed attributes the signature is over them, and they
            // carry the type and the digest of what was signed, as for
            // CMS_verify().
            let attributes = signer.has_signed_attributes();
            if attributes && !signer.content_type_is_data() {
                continue;
            }
            let ed25519 = signer.signature_is_ed25519();
            let digest = signer.digest();
            for trusted in &self.certificates {
                // One that names its key is only tried with that.
                if key.is_some_and(|key| *key != trusted.sha256[..]) {
                    continue;
                }
                self.tried_ed25519 |= ed25519 && trusted.ed25519;
                // No signature of a key that takes no digest counts, so
                // none is verified.
                if trusted.digests.is_empty() {
                    let name = trusted.type_name.as_deref().unwrap_or("unknown");
                    self.no_digest.get_or_insert_with(|| name.to_string());
                    continue;
                }
                // Our certificate, whatever the signature carries.
                if !signer.verify(&trusted.certificate, &mut self.digests, attributes) {
                    continue;
                }
                // The key made it, and it counts only over a digest the
                // key takes. One over another digest is checked first, so
                // that what check says names it only for a signature of
                // that key.
                if digest.is_some_and(|digest| trusted.digests.contains(&digest)) {
                    return true;
                }
                self.outside = self.outside.or(digest);
            }
        }
        false
    }
}

impl Write for Pkcs7Verifier {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.digests.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn how_each_type_of_key_signs() {
        // Releases of OpenSSL as OpenSSL_version_num() counts them: 3.0.0
        // and 3.4.8 before 3.5, and 3.5.0 and 3.6.5 from then on.
        let before = [0x3000_0000, 0x3040_0080];
        let since = [0x3050_0000, 0x3060_0050];
        let plain = |digest| Ok((digest, false));
        let attributes = |digest| Ok((digest, true));
        let ed25519 = Err("an Ed25519 key, which needs OpenSSL 3.5 or later");
        let ml_dsa = Err("an ML-DSA key, which needs OpenSSL 3.5 or later");
        let slh_dsa = Err("an SLH-DSA key, which needs OpenSSL 3.5 or later");
        let ed448 = Err("an Ed448 key, which pkcs7 can't sign with");
        let shake = Err("an SLH-DSA-SHAKE key, which pkcs7 can't sign with");
        let (sha256, sha384, sha512) = (Digest::Sha256, Digest::Sha384, Digest::Sha512);
        for (key_type, before_3_5, from_3_5) in [
            (KeyType::Rsa(2048), plain(sha256), plain(sha256)),
            (KeyType::Rsa(4096), plain(sha256), plain(sha256)),
            (KeyType::Rsa(7680), plain(sha384), plain(sha384)),
            (KeyType::Rsa(15360), plain(sha512), plain(sha512)),
            (KeyType::Ec(128), plain(sha256), plain(sha256)),
            (KeyType::Ec(192), plain(sha384), plain(sha384)),
            (KeyType::Ec(256), plain(sha512), plain(sha512)),
            (KeyType::Ed25519, ed25519, attributes(sha512)),
            (KeyType::Ed448, ed448, ed448),
            (KeyType::MlDsa, ml_dsa, attributes(sha512)),
            (KeyType::SlhDsaSha2(Digest::Sha256), slh_dsa, attributes(sha256)),
            (KeyType::SlhDsaSha2(Digest::Sha512), slh_dsa, attributes(sha512)),
            (KeyType::SlhDsaShake, shake, shake),
        ] {
            for (versions, expected) in [(before, before_3_5), (since, from_3_5)] {
                for version in versions {
                    let made = digest_and_attributes(key_type, version);
                    assert_eq!(made, expected, "{:?} with {:#x}", key_type, version);
                }
            }
        }
    }

    /// The table of the digests that a signature by a key of each type may
    /// be over, the one fsmanifest signs with first, as the systemd and the
    /// erofs-utils ports have it as well.
    #[test]
    fn the_digests_of_each_type_of_key() {
        use Digest::{Sha256, Sha384, Sha512};
        let from_sha256: &[Digest] = &[Sha256, Sha384, Sha512];
        let from_sha384: &[Digest] = &[Sha384, Sha512];
        let sha512: &[Digest] = &[Sha512];
        let none: &[Digest] = &[];
        for (key_type, taken) in [
            // RSA by the size of its modulus, in the steps of SP 800-57.
            (KeyType::Rsa(2048), from_sha256),
            (KeyType::Rsa(3071), from_sha256),
            (KeyType::Rsa(3072), from_sha256),
            (KeyType::Rsa(4096), from_sha256),
            (KeyType::Rsa(7679), from_sha256),
            (KeyType::Rsa(7680), from_sha384),
            (KeyType::Rsa(15359), from_sha384),
            (KeyType::Rsa(15360), sha512),
            (KeyType::Rsa(16384), sha512),
            // EC by the strength libcrypto rates it with: P-224, P-256,
            // P-384 and P-521.
            (KeyType::Ec(112), from_sha256),
            (KeyType::Ec(128), from_sha256),
            (KeyType::Ec(192), from_sha384),
            (KeyType::Ec(256), sha512),
            (KeyType::Ed25519, sha512),
            (KeyType::MlDsa, sha512),
            (KeyType::SlhDsaSha2(Sha256), &[Sha256]),
            (KeyType::SlhDsaSha2(Sha512), sha512),
            (KeyType::Ed448, none),
            (KeyType::SlhDsaShake, none),
        ] {
            assert_eq!(digests(key_type), taken, "{:?}", key_type);
        }
        // Every digest the signer signs with is one the verifier takes.
        for key_type in [KeyType::Rsa(2048), KeyType::Ec(192), KeyType::MlDsa] {
            let (digest, _) = digest_and_attributes(key_type, 0x3060_0050).unwrap();
            assert!(digests(key_type).contains(&digest), "{:?}", key_type);
        }
    }
}
