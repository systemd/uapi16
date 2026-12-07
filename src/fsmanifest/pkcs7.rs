// SPDX-License-Identifier: LGPL-2.1-or-later
//! pkcs7 signatures: SignedData of CMS in DER, detached and over data,
//! with the SHA-256 of the certificate of the key in the key field, as
//! systemd makes them.

use std::io::{self, Write};
use std::path::Path;

use uapi16::SignatureObject;

use crate::failure::Failure;
use crate::keys;
use crate::libcrypto::{Certificate, CmsSigner, Digest, KeyType, Libcrypto, PrivateKey, OPENSSL_3_2};

/// The mechanism of pkcs7 signatures.
pub(crate) const MECHANISM: &str = "pkcs7";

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
    /// certificate in the PEM file `certificate`, which is one that
    /// systemd and erofs-utils take, so its signatures verify there.
    pub(crate) fn new(private_key: &Path, certificate: &Path) -> Result<Pkcs7Signer, Failure> {
        let lib = libcrypto()?;
        let pem = keys::read(certificate)?;
        let mut certificates =
            Certificate::read_all(lib, &pem).map_err(|problem| Failure::key(certificate, problem))?;
        let cert = match (certificates.pop(), certificates.len()) {
            (Some(cert), 0) => cert,
            (Some(_), _) => return Err(Failure::key(certificate, "more than one certificate in PEM")),
            (None, _) => return Err(Failure::key(certificate, "no certificate in PEM")),
        };
        if let Some(problem) = cert.problem() {
            return Err(Failure::key(certificate, format!("the certificate {}", problem)));
        }
        let sha256 = cert.sha256().map_err(|problem| Failure::key(certificate, problem))?;
        let pem = keys::read(private_key)?;
        let key = PrivateKey::read(lib, &pem, || keys::ask_passphrase(private_key))
            .map_err(|problem| Failure::key(private_key, problem))?;
        // As systemd signs. Without signed attributes the signature is over
        // the digest of the content, the default one of the key. That
        // keeps it small, and the same for the same content where the
        // algorithm is deterministic. EdDSA signs the whole of what it
        // signs at once, and can't take it in pieces. So RFC 8419 has
        // signed attributes for it, which carry the digest, SHA-512. Ed448
        // would want SHAKE256, which systemd doesn't take.
        let (digest, attributes) = match key.key_type() {
            KeyType::Ed448 => return Err(Failure::key(private_key, "an Ed448 key, which pkcs7 can't sign with")),
            // OpenSSL before 3.2 refuses EdDSA with the digest that CMS
            // needs, once all of the content went through.
            KeyType::Ed25519 if lib.version_number() < OPENSSL_3_2 => {
                return Err(Failure::key(
                    private_key,
                    "an Ed25519 key, which needs OpenSSL 3.2 or later",
                ))
            }
            KeyType::Ed25519 => (Some(Digest::Sha512), true),
            KeyType::Rsa | KeyType::Ec => (None, false),
            // libcrypto signs with the others, such as RSA-PSS, whose
            // SignerInfo says rsaEncryption, and SM2, which signs SM3, and
            // no verifier takes what it makes.
            KeyType::Other => {
                let which = key
                    .type_name()
                    .map_or_else(|| "another type".to_string(), |name| format!("the type {}", name));
                return Err(Failure::key(
                    private_key,
                    format!("a key of {}, and pkcs7 signs with RSA, EC and Ed25519 keys", which),
                ));
            }
        };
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
