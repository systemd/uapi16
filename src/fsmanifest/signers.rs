// SPDX-License-Identifier: LGPL-2.1-or-later
//! The signers of a manifest, as the command lines of generate and sign
//! ask for them.

use std::io::{self, Write};
use std::path::PathBuf;

use uapi16::SignatureObject;

use crate::failure::Failure;
use crate::pkcs7::Pkcs7Signer;

/// What `--help` of generate and of sign says of the options of signing.
macro_rules! signing_help {
    () => {
        "\
Signing:
  --private-key=PATH
                   Sign with the private key in the PEM file PATH: a
                   pkcs7 signature, as systemd makes them, which needs
                   libcrypto.so.3 of OpenSSL 3. An encrypted key asks
                   for its passphrase on the terminal: one line of at
                   most 1024 bytes. What was typed ahead is dropped.
                   Without a terminal, decrypt the key into a pipe, see
                   EXAMPLES in fsmanifest(1). The key should sign
                   nothing but manifests: nothing in a pkcs7 signature
                   marks it as one of a manifest.
  --certificate=PATH
                   The certificate in the PEM file PATH of the key of
                   the --private-key in the same place.

Each key of these options can be given more than once, and makes a
signature of its own, in the order given. A manifest has 16 signature
objects at most, as check takes no more. A signature is over everything
in front of the first signature object. Where a signer fails, no new
file is left. Standard output has what went out before then, which ends
without a trailer, so no reader takes it.
"
    };
}

pub(crate) use signing_help;

/// The signers a command line asks for.
#[derive(Debug, Default)]
pub(crate) struct Signing {
    /// `--private-key`, in the order given.
    private_keys: Vec<PathBuf>,
    /// `--certificate`, in the order given, one for each private key.
    certificates: Vec<PathBuf>,
}

impl Signing {
    /// The options of signing, without their dashes.
    pub(crate) const OPTIONS: [&'static str; 2] = ["private-key", "certificate"];

    /// Takes the option `option` of signing, one of [`Signing::OPTIONS`],
    /// with its value, which `parser` reads.
    pub(crate) fn take(&mut self, option: &str, parser: &mut lexopt::Parser) -> Result<(), lexopt::Error> {
        let value = parser.value()?;
        match option {
            "private-key" => self.private_keys.push(value.into()),
            _ => self.certificates.push(value.into()),
        }
        Ok(())
    }

    /// Checks the options once the command line was read: each private key
    /// has its certificate.
    pub(crate) fn check(&self) -> Result<(), lexopt::Error> {
        if self.private_keys.len() != self.certificates.len() {
            return Err("every --private-key needs a --certificate, and the other way round".into());
        }
        Ok(())
    }

    /// Whether any signer is asked for.
    pub(crate) fn signs(&self) -> bool {
        !self.private_keys.is_empty()
    }

    /// The signers, ready to sign what is written to them: the keys and
    /// certificates are read.
    pub(crate) fn start(&self) -> Result<Signers, Failure> {
        let pkcs7 = self
            .private_keys
            .iter()
            .zip(&self.certificates)
            .map(|(private_key, certificate)| Pkcs7Signer::new(private_key, certificate))
            .collect::<Result<_, _>>()?;
        Ok(Signers { pkcs7, failed: None })
    }
}

/// The signers of a manifest. What is written to them goes to each of
/// them.
pub(crate) struct Signers {
    pkcs7: Vec<Pkcs7Signer>,
    /// What failed when something was written to them, which says it
    /// better than the error the library makes of it.
    failed: Option<Failure>,
}

impl Signers {
    /// The signature objects of the signatures over what was written, in
    /// the order the command line has the signers in. Where one fails,
    /// this fails.
    pub(crate) fn finish(self) -> Result<Vec<SignatureObject>, Failure> {
        let Signers { pkcs7, .. } = self;
        let mut signatures = Vec::with_capacity(pkcs7.len());
        for signer in pkcs7 {
            signatures.push(signer.finish()?);
        }
        Ok(signatures)
    }

    /// What failed when something was written to them, if anything did.
    pub(crate) fn take_failure(&mut self) -> Option<Failure> {
        self.failed.take()
    }

    fn write_all_to_each(&mut self, bytes: &[u8]) -> io::Result<()> {
        for signer in &mut self.pkcs7 {
            signer.write_all(bytes)?;
        }
        Ok(())
    }
}

impl Write for Signers {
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

    /// What the options of signing `args` ask for.
    fn signing(args: &[&str]) -> Result<Signing, String> {
        let mut parser = lexopt::Parser::from_args(args.iter().copied());
        let mut signing = Signing::default();
        while let Some(arg) = parser.next().map_err(|e| e.to_string())? {
            match arg {
                lexopt::Arg::Long(option) if Signing::OPTIONS.contains(&option) => {
                    let option = option.to_string();
                    signing.take(&option, &mut parser).map_err(|e| e.to_string())?;
                }
                other => return Err(other.unexpected().to_string()),
            }
        }
        signing.check().map_err(|e| e.to_string())?;
        Ok(signing)
    }

    #[test]
    fn options() {
        let none = signing(&[]).unwrap();
        assert!(!none.signs());
        let both = signing(&[
            "--private-key=a.key",
            "--certificate",
            "a.crt",
            "--private-key=b.key",
            "--certificate=b.crt",
        ])
        .unwrap();
        assert!(both.signs());
        assert_eq!(both.private_keys, [PathBuf::from("a.key"), PathBuf::from("b.key")]);
        assert_eq!(both.certificates, [PathBuf::from("a.crt"), PathBuf::from("b.crt")]);
        let unpaired = "every --private-key needs a --certificate, and the other way round";
        for args in [
            &["--private-key=a"][..],
            &["--certificate=a"],
            &["--private-key=a", "--certificate=a", "--private-key=b"],
            &["--certificate=a", "--certificate=b", "--private-key=a"],
        ] {
            assert_eq!(signing(args).unwrap_err(), unpaired, "{:?}", args);
        }
        assert_eq!(
            signing(&["--certificate"]).unwrap_err(),
            "missing argument for option '--certificate'"
        );
    }
}
