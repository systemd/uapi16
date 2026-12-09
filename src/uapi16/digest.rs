// SPDX-License-Identifier: LGPL-2.1-or-later
//! The hashes a manifest gives for the data of files.

use std::fmt;
use std::io;
use std::str::FromStr;

use sha2::Digest as _;

use crate::error::InvalidValue;
use crate::hex::Hex;

/// A SHA-256 hash, as the `sha256` field of a file object and the
/// `encodedSha256` and `originalSha256` fields of a contents object have
/// it.
///
/// It prints as 64 lower case hex digits and parses from 64 hex digits of
/// either case. Text with anything else in it, such as whitespace between
/// the digits, is refused.
///
/// ```
/// use uapi16::Sha256;
///
/// let hash = Sha256::digest(b"hello");
/// assert_eq!(
///     hash.to_string(),
///     "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
/// );
/// assert_eq!(hash.to_string().parse(), Ok(hash));
/// let spaced = "2cf2 4dba 5fb0 a30e 26e8 3b2a c5b9 e29e 1b16 1e5c 1fa7 425e 7304 3362 938b 9824";
/// assert!(spaced.parse::<Sha256>().is_err());
/// assert_eq!(Sha256::digest(b""), Sha256::EMPTY);
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Sha256([u8; Sha256::SIZE]);

impl Sha256 {
    /// The size of the hash in bytes.
    pub const SIZE: usize = 32;
    /// The hash of no data. Data of size 0 has this hash, and only it
    /// does.
    pub const EMPTY: Sha256 = Sha256([
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24, 0x27, 0xae,
        0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
    ]);

    /// The hash of `data`.
    pub fn digest(data: &[u8]) -> Sha256 {
        Sha256(sha2::Sha256::digest(data).into())
    }

    /// The bytes of the hash.
    pub fn as_bytes(&self) -> &[u8; Sha256::SIZE] {
        &self.0
    }
}

impl From<[u8; Sha256::SIZE]> for Sha256 {
    fn from(bytes: [u8; Sha256::SIZE]) -> Sha256 {
        Sha256(bytes)
    }
}

impl From<Sha256> for [u8; Sha256::SIZE] {
    fn from(hash: Sha256) -> [u8; Sha256::SIZE] {
        hash.0
    }
}

impl AsRef<[u8]> for Sha256 {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Display for Sha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Hex(&self.0).fmt(f)
    }
}

impl fmt::Debug for Sha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sha256({})", self)
    }
}

impl FromStr for Sha256 {
    type Err = InvalidValue;

    fn from_str(text: &str) -> Result<Sha256, InvalidValue> {
        Hex::decode_array(text)
            .map(Sha256)
            .ok_or_else(|| InvalidValue::with_text("the hex digits of a hash", text))
    }
}

/// Computes the [`Sha256`] of data that comes in pieces, such as the
/// data of a file a manifest is written for. It is an [`io::Write`], so
/// [`io::copy`] hands it data as well, such as a run of zero bytes for a
/// hole of a sparse file that was not read.
///
/// It is for the hashes a manifest records, of the data of files, and for
/// what a caller checks against them. It is no digest to sign or to verify
/// a signature with: a signer signs the signed part itself, see
/// [`Reader::open_with_tee`](crate::Reader::open_with_tee).
///
/// ```
/// use std::io::{self, Read, Write};
/// use uapi16::{Sha256, Sha256Context};
///
/// let mut context = Sha256Context::new();
/// context.update(b"hel");
/// context.write_all(b"lo")?;
/// assert_eq!(context.finish(), Sha256::digest(b"hello"));
/// let mut context = Sha256Context::new();
/// io::copy(&mut io::repeat(0).take(3), &mut context)?;
/// assert_eq!(context.finish(), Sha256::digest(&[0; 3]));
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Debug, Default)]
pub struct Sha256Context(sha2::Sha256);

impl Sha256Context {
    /// A computation that has taken no data yet, the same as the default
    /// one.
    pub fn new() -> Sha256Context {
        Sha256Context::default()
    }

    /// Takes more of the data.
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    /// Ends the computation and gives the hash of all the data.
    pub fn finish(self) -> Sha256 {
        Sha256(self.0.finalize().into())
    }
}

impl io::Write for Sha256Context {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.update(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The FIPS 180-4 vectors.
    #[test]
    fn vectors() {
        for (data, expected) in [
            (
                &b""[..],
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                &b"abc"[..],
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                &b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"[..],
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
        ] {
            assert_eq!(Sha256::digest(data).to_string(), expected);
            let mut context = Sha256Context::default();
            for piece in data.chunks(7) {
                context.update(piece);
            }
            assert_eq!(context.finish(), Sha256::digest(data));
        }
        assert_eq!(Sha256::digest(b""), Sha256::EMPTY);
    }

    /// The hash of `data` computed with a context the data is written to.
    fn computed(data: &[u8]) -> Sha256 {
        use std::io::Write;

        let mut context = Sha256Context::default();
        context.write_all(data).unwrap();
        context.finish()
    }

    #[test]
    fn contexts() {
        assert_eq!(computed(b""), Sha256::EMPTY);
        assert_eq!(computed(b"hello"), Sha256::digest(b"hello"));
    }

    /// A run of zero bytes goes in through io::copy() from io::repeat(),
    /// as the context is io::Write. What sha256sum prints for no data, for
    /// 4096 zero bytes and for 1 MiB of them.
    #[test]
    fn runs_of_zeros() {
        use std::io::Read;

        for (size, expected) in [
            (0, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
            (4096, "ad7facb2586fc6e966c004d7d1d16b024f5805ff7cb47c7a85dabd8b48892ca7"),
            (
                1024 * 1024,
                "30e14955ebf1352266dc2ff8067e68104607e750abb9d3b36582b8af909fcb58",
            ),
        ] {
            let mut context = Sha256Context::new();
            io::copy(&mut io::repeat(0).take(size), &mut context).unwrap();
            assert_eq!(context.finish().to_string(), expected, "{}", size);
        }
    }

    #[test]
    fn text() {
        let hash = Sha256::digest(b"hello");
        let hex = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
        assert_eq!(hash.to_string(), hex);
        assert_eq!(format!("{:?}", hash), format!("Sha256({})", hex));
        assert_eq!(hex.parse(), Ok(hash));
        assert_eq!(hex.to_uppercase().parse(), Ok(hash));
        // Exactly 64 hex digits and nothing else, so also no whitespace
        // between them, which systemd passes over.
        let spaced = "2cf2 4dba 5fb0 a30e 26e8 3b2a c5b9 e29e 1b16 1e5c 1fa7 425e 7304 3362 938b 9824";
        for text in [
            "",
            "00",
            &hex[1..],
            &format!("{}0", hex),
            &format!("{}00", hex),
            &"zz".repeat(32),
            spaced,
            &format!(" {}", hex),
            &format!("{}\n", hex),
            &format!("{}\t{}", &hex[..32], &hex[32..]),
            &format!("{} {}", &hex[..31], &hex[32..]),
            &format!("+{}", &hex[1..]),
            &format!("0x{}", &hex[2..]),
        ] {
            let refused = InvalidValue::with_text("the hex digits of a hash", text);
            assert_eq!(text.parse::<Sha256>(), Err(refused), "{:?}", text);
        }
        assert_eq!(Sha256::from(*hash.as_bytes()), hash);
        assert_eq!(<[u8; 32]>::from(hash), *hash.as_bytes());
        assert_eq!(hash.as_ref(), &hash.as_bytes()[..]);
    }
}
