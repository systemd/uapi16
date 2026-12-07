// SPDX-License-Identifier: LGPL-2.1-or-later
//! The sources of a file object: the places its data can be taken from,
//! what each says of the data there, whether a consumer can take it, and
//! the plan to take it. A consumer reads, fetches, decodes and hashes
//! itself.

use std::fmt;
use std::ops::{BitOr, BitOrAssign};

use crate::object::{ContentsLocation, ContentsObject, FileObject, InodeType};
use crate::wipe::WipedString;
use crate::{FilePath, Sha256};

/// The URLs a consumer fetches without vetting them first: those of the two
/// schemes the specification has, which a URL can spell in any case (RFC
/// 3986, 3.1).
const URL_SCHEMES: [&str; 2] = ["http://", "https://"];
/// The encoding that stands for none in HTTP, which the specification has
/// consumers refuse.
const IDENTITY_ENCODING: &str = "identity";
/// The header fields that the HTTP client of a consumer sets itself, from
/// the request it makes and the connection it makes it over. A manifest
/// that gives one is not to be followed. The list is the one of systemd's
/// HTTP client, src/import/web-util.c.
const CLIENT_HEADER_FIELDS: [&str; 19] = [
    "Accept-Encoding",
    "Connection",
    "Content-Encoding",
    "Content-Length",
    "Expect",
    "Host",
    "If-Match",
    "If-Modified-Since",
    "If-None-Match",
    "If-Range",
    "If-Unmodified-Since",
    "Keep-Alive",
    "Proxy-Authorization",
    "Proxy-Connection",
    "Range",
    "TE",
    "Trailer",
    "Transfer-Encoding",
    "Upgrade",
];

/// What a consumer takes of the sources of a file object: the kinds of
/// sources it takes, which [`FileObject::sources`] hands out, and what it
/// can do with them, which [`Source::refused`] judges them by. A consumer
/// can refuse more on its own, but it waives a refusal of the library only
/// with a bit here: [`Accept::URL_OTHER`], [`Accept::ENCODING_OTHER`],
/// [`Accept::UNVERIFIABLE`], [`Accept::RANGE`] or [`Accept::CUT`].
///
/// The bits are those of the C API, so a set of them is a number there.
/// Debug names them.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Accept(u64);

impl Accept {
    /// Nothing.
    pub const NONE: Accept = Accept(0);
    /// Sources that are files below the directory of the manifest.
    pub const FILE: Accept = Accept(1 << 0);
    /// Sources at a URL, which the consumer fetches.
    pub const URL: Accept = Accept(1 << 1);
    /// Sources that the manifest carries itself.
    pub const LITERAL: Accept = Accept(1 << 2);
    /// Sources that no hash covers.
    pub const UNVERIFIABLE: Accept = Accept(1 << 3);
    /// The consumer can read a range of the bytes a source has stored:
    /// pread(), an HTTP range request. A literal never needs it.
    pub const RANGE: Accept = Accept(1 << 4);
    /// The consumer can read all of a source, check it, decode it, and cut
    /// the data out of it.
    pub const CUT: Accept = Accept(1 << 5);
    /// URLs of other schemes than http and https. The consumer vets them.
    pub const URL_OTHER: Accept = Accept(1 << 6);
    /// Content codings that have no bit of their own here. The consumer
    /// vets their names.
    pub const ENCODING_OTHER: Accept = Accept(1 << 7);
    /// The content coding gzip, which the consumer decodes, and so on for
    /// the others: those of the IANA registry of HTTP content codings.
    pub const GZIP: Accept = Accept(1 << 16);
    /// The content coding deflate.
    pub const DEFLATE: Accept = Accept(1 << 17);
    /// The content coding br, Brotli.
    pub const BR: Accept = Accept(1 << 18);
    /// The content coding zstd.
    pub const ZSTD: Accept = Accept(1 << 19);
    /// The content coding compress.
    pub const COMPRESS: Accept = Accept(1 << 20);
    /// The content coding dcb, a dictionary-compressed Brotli stream.
    pub const DCB: Accept = Accept(1 << 21);
    /// The content coding dcz, a dictionary-compressed Zstandard stream.
    pub const DCZ: Accept = Accept(1 << 22);
    /// Every bit there is: every kind of source, every refusal that a bit
    /// waives, and every content coding with a bit. It grows with each bit
    /// a later version adds, so it is no value for a caller, who would
    /// waive refusals it does not know of. The C API tells a bit from none
    /// with it.
    #[cfg(any(test, feature = "capi"))]
    pub(crate) const ALL: Accept = Accept(0xff | (0x7f << 16));

    /// Every bit, by the name of its constant, in their order.
    const NAMES: [(&'static str, Accept); 15] = [
        ("FILE", Accept::FILE),
        ("URL", Accept::URL),
        ("LITERAL", Accept::LITERAL),
        ("UNVERIFIABLE", Accept::UNVERIFIABLE),
        ("RANGE", Accept::RANGE),
        ("CUT", Accept::CUT),
        ("URL_OTHER", Accept::URL_OTHER),
        ("ENCODING_OTHER", Accept::ENCODING_OTHER),
        ("GZIP", Accept::GZIP),
        ("DEFLATE", Accept::DEFLATE),
        ("BR", Accept::BR),
        ("ZSTD", Accept::ZSTD),
        ("COMPRESS", Accept::COMPRESS),
        ("DCB", Accept::DCB),
        ("DCZ", Accept::DCZ),
    ];

    /// The content codings with a bit, by the names the IANA registry has
    /// for them.
    const ENCODINGS: [(&'static str, Accept); 7] = [
        ("gzip", Accept::GZIP),
        ("deflate", Accept::DEFLATE),
        ("br", Accept::BR),
        ("zstd", Accept::ZSTD),
        ("compress", Accept::COMPRESS),
        ("dcb", Accept::DCB),
        ("dcz", Accept::DCZ),
    ];

    /// Whether this has every bit of `other`.
    pub const fn contains(self, other: Accept) -> bool {
        self.0 & other.0 == other.0
    }

    /// The bit of the content coding `name`, whatever its case, as HTTP
    /// takes it. None for one without a bit, which only
    /// [`Accept::ENCODING_OTHER`] takes.
    pub fn from_encoding(name: &str) -> Option<Accept> {
        let mut known = Accept::ENCODINGS.into_iter();
        known
            .find(|(known, _)| known.eq_ignore_ascii_case(name))
            .map(|(_, bit)| bit)
    }

    /// The bits, as C has them.
    #[cfg(feature = "capi")]
    pub(crate) const fn bits(self) -> u64 {
        self.0
    }

    /// The bits `bits` of C, unless one of them is the bit of nothing.
    #[cfg(feature = "capi")]
    pub(crate) const fn from_bits(bits: u64) -> Option<Accept> {
        if bits & !Accept::ALL.0 != 0 {
            return None;
        }
        Some(Accept(bits))
    }
}

impl BitOr for Accept {
    type Output = Accept;

    fn bitor(self, other: Accept) -> Accept {
        Accept(self.0 | other.0)
    }
}

impl BitOrAssign for Accept {
    fn bitor_assign(&mut self, other: Accept) {
        self.0 |= other.0;
    }
}

impl fmt::Debug for Accept {
    /// The names of the bits, such as `Accept(FILE | GZIP)`, and
    /// `Accept(NONE)` for none of them.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut names = Accept::NAMES.into_iter().filter(|&(_, bit)| self.contains(bit));
        f.write_str("Accept(")?;
        match names.next() {
            Some((name, _)) => f.write_str(name)?,
            None => f.write_str("NONE")?,
        }
        for (name, _) in names {
            write!(f, " | {}", name)?;
        }
        f.write_str(")")
    }
}

/// Why a consumer can't take a source. [`Source::refused`] gives the first
/// one that applies, in the order of the variants.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Refused {
    /// The URL is neither an http nor an https one, whatever the case of
    /// its scheme, and the consumer does not take [`Accept::URL_OTHER`].
    UrlScheme,
    /// The data is stored in the encoding identity, which stands for none.
    /// The specification has consumers refuse it.
    IdentityEncoding,
    /// The contents object names no place, so the data would be in the file
    /// of the object's own name, and the object is the root: its name is
    /// that of the directory of the manifest, which is no file.
    NoFile,
    /// The data is stored in an encoding whose bit the consumer does not
    /// take, or in one without a bit and the consumer does not take
    /// [`Accept::ENCODING_OTHER`].
    Encoding,
    /// The HTTP header fields have one that the HTTP client sets itself,
    /// such as `Host` or `Range`, whatever its case. The specification lets
    /// consumers refuse such a source.
    ClientHeaderField,
    /// No hash covers the data, and the consumer does not take
    /// [`Accept::UNVERIFIABLE`]. A literal is covered by the manifest, which
    /// carries it.
    Unverifiable,
    /// The plan reads a range of the stored bytes and the consumer does not
    /// take [`Accept::RANGE`], or it cuts the data out of what was read and
    /// the consumer does not take [`Accept::CUT`].
    Part,
    /// The source is a literal that is too short for the plan: the bytes
    /// it reads, `stored_size` of them from `stored_offset` on, do not lie
    /// inside the literal. Nothing waives it. A reader refuses a manifest
    /// with such a literal, so only an object a caller changed has one,
    /// such as one given a size larger than its literal.
    ShortLiteral,
}

impl Refused {
    /// The name of the refusal, such as `unverifiable`, for a consumer
    /// that passes it on. The names are stable.
    pub const fn as_str(self) -> &'static str {
        match self {
            Refused::UrlScheme => "urlScheme",
            Refused::IdentityEncoding => "identityEncoding",
            Refused::NoFile => "noFile",
            Refused::Encoding => "encoding",
            Refused::ClientHeaderField => "clientHeaderField",
            Refused::Unverifiable => "unverifiable",
            Refused::Part => "part",
            Refused::ShortLiteral => "shortLiteral",
        }
    }
}

impl fmt::Display for Refused {
    /// The name of the refusal, see [`Refused::as_str`].
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Where a source has its data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SourceLocation<'a> {
    /// A file below the directory of the manifest. Its path leads out of
    /// the directory by none of its components, but a symbolic link in the
    /// directory can, see [`Source`].
    File(&'a FilePath),
    /// No file, where the data would be in the file of the object's own
    /// name and the object is the root: the contents object of the root
    /// that names no place, `{}`. The root's name is that of the directory
    /// of the manifest, which is no file, so [`Refused::NoFile`] refuses
    /// such a source. It is one of the kind [`Accept::FILE`] all the same.
    NoFile,
    /// A URL, an absolute URI, which the consumer fetches.
    Url(&'a str),
    /// The bytes the manifest carries, as they are stored.
    Literal(&'a [u8]),
}

/// How to take the data of a file object from a source: read the stored
/// bytes `[stored_offset, stored_offset + stored_size)` and check them
/// against `stored_sha256`, decode them where the source has an encoding
/// and check all of what that gives against `decoded_size` and
/// `decoded_sha256`, take `[cut_offset, cut_offset + data_size)` of it, and
/// check that against `data_sha256`. A size that is None reaches to the
/// end, and a hash that is None checks nothing. Each hash is in the plan
/// once, so a consumer that checks every one it has checks each of them
/// once.
///
/// The data starts at [`Source::offset`] in the decoded source, which is
/// `stored_offset + cut_offset`, and is `data_size` long.
///
/// | Source | Read | `stored_sha256` | Decode | Cut | `data_sha256` | Flag |
/// |---|---|---|---|---|---|---|
/// | encoded | all of it | `encodedSha256` | yes | the data | the object's | `cut` |
/// | unencoded, with a hash of the object, or a literal | the data | the hash of all of it where the data is all of it, else the object's | no | none | the object's, unless `stored_sha256` is it | `range` |
/// | unencoded, without, with a hash of all of it | all of it | `originalSha256` | no | the data | none | `cut` |
/// | unencoded, without any hash | the data | none | no | none | none | `range` |
///
/// `decoded_size` and `decoded_sha256` are `originalSize` and
/// `originalSha256` for an encoded source, the hash where it is not the one
/// of the data.
///
/// `range` is set where the data is known to be a part of the stored
/// bytes: it starts past 0, or the size of all of them is known and
/// larger. A plan without it reads the stored bytes from their start, as
/// many as `stored_size` says, and `stored_sha256` finds more where the
/// plan has it. `cut` is set where the plan reads all of the source and
/// the data is not known to be all of what that gives: it starts past 0,
/// or it has a size and all of it has none or another one. Where a hash of
/// the data checks it, `cut` is set only where the data is known to be a
/// part, as `range` is: a consumer that does not cut keeps all of what it
/// read and decoded, and `data_sha256` finds more. Without one, a consumer
/// that does not cut would keep more than the data and nothing would find
/// it, so [`Source::refused`] refuses the source to it as a
/// [`Refused::Part`].
///
/// The reader checks a literal as far as it can without decoding it: the
/// stored bytes against `encodedSize` and `encodedSha256`, and those of one
/// without an encoding against `originalSize` and `originalSha256` as
/// well, and against the hash of the object the data in it, from the
/// offset on, as long as the object is. So a consumer does not hash a
/// literal without an encoding again. One that decodes a literal checks
/// what that gives against `decoded_size`, `decoded_sha256` and
/// `data_sha256` itself, as it does for every source with an encoding.
///
/// Every plan keeps to these rules, so a consumer need not check them:
///
/// - `range` comes neither with an encoding nor with `cut`.
/// - A plan with `cut` has `stored_offset` 0, and one without it
///   `cut_offset` 0. So at most one of the two is not 0, and with neither
///   flag both are 0: the data starts at the start of the source, as it
///   does for the implied one.
/// - Only a source with an encoding has `decoded_size` and
///   `decoded_sha256`.
/// - A literal without an encoding has `stored_size` and `data_size`, and
///   `cut_offset` 0: its data is `[stored_offset, stored_offset +
///   stored_size)` of the literal. An encoded one has `stored_offset` 0
///   and `stored_size`. The bytes to read lie inside the literal, or
///   [`Source::refused`] refuses the source as a
///   [`Refused::ShortLiteral`], whatever the consumer takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SourcePlan {
    /// The data is a part of the stored bytes: read only the range of them.
    pub range: bool,
    /// The data is a part of what is read and decoded, or not known to be
    /// all of it: read all of the source, check it, decode it if it is
    /// encoded, and cut the data out.
    pub cut: bool,
    /// Where the bytes to read start in the stored bytes.
    pub stored_offset: u64,
    /// How many there are, or None to the end.
    pub stored_size: Option<u64>,
    /// The hash of exactly those bytes.
    pub stored_sha256: Option<Sha256>,
    /// The size of all of the decoded bytes, of an encoded source.
    pub decoded_size: Option<u64>,
    /// Their hash, of an encoded source.
    pub decoded_sha256: Option<Sha256>,
    /// Where the data starts in what was read and decoded.
    pub cut_offset: u64,
    /// How long the data is, or None to the end.
    pub data_size: Option<u64>,
    /// The hash of the data.
    pub data_sha256: Option<Sha256>,
}

impl SourcePlan {
    /// Whether a hash covers the data: one of the plan's.
    fn has_hash(&self) -> bool {
        self.stored_sha256.is_some() || self.decoded_sha256.is_some() || self.data_sha256.is_some()
    }

    /// Whether the bytes the plan reads lie inside stored bytes that are
    /// `len` long.
    fn reads_inside(&self, len: u64) -> bool {
        match self.stored_size {
            Some(size) => self.stored_offset.checked_add(size).is_some_and(|end| end <= len),
            None => self.stored_offset <= len,
        }
    }
}

/// One place the data of a file object can be taken from: a contents object
/// of the object, or for a regular file without any, the file of its own
/// name below the directory of the manifest, which the specification
/// implies. [`FileObject::sources`] hands them out, judged by what a
/// consumer takes.
///
/// A consumer opens a file source below the directory of the manifest, and
/// nowhere else: with openat2() and RESOLVE_BENEATH, RESOLVE_NO_SYMLINKS and
/// RESOLVE_NO_MAGICLINKS, so that a symbolic link planted in the directory
/// can't make a privileged copy read what the planter can't, and with
/// O_RDONLY, O_NONBLOCK, O_NOCTTY and O_CLOEXEC, so that a FIFO there
/// doesn't block the open. Then fstat() says whether it is a regular file
/// of a size that fits: at least as long as the data and its offset for an
/// unencoded source, and as long as [`Source::original_size`] where that is
/// known. For an encoded one it is as long as [`Source::encoded_size`]. A
/// consumer that looks at the file with O_PATH first passes O_PATH with
/// O_CLOEXEC alone: openat2() fails with EINVAL where O_PATH comes with
/// another flag than O_CLOEXEC, O_DIRECTORY, O_NOFOLLOW and, since Linux
/// 7.2, O_EMPTYPATH.
#[derive(Clone, Copy)]
pub struct Source<'a> {
    object: &'a FileObject,
    index: usize,
    accept: Accept,
}

impl FileObject {
    /// The sources of the kinds `accept` has, in the order of the manifest,
    /// each judged by the rest of `accept`, see [`Source::refused`]. Those
    /// of other kinds are passed over. A source is a contents object, and a
    /// regular file without any has one source, which the specification
    /// implies: the file of its own name. An object of another type without
    /// contents objects has none.
    pub fn sources(&self, accept: Accept) -> impl Iterator<Item = Source<'_>> {
        (0..self.source_count())
            .map(move |index| Source {
                object: self,
                index,
                accept,
            })
            .filter(move |source| accept.contains(source.kind()))
    }

    /// How many sources the object has: one per contents object, and one
    /// for a regular file without any.
    pub(crate) fn source_count(&self) -> usize {
        match self.contents().len() {
            0 if self.inode_type() == InodeType::Regular => 1,
            count => count,
        }
    }

    /// Source number `index`, whatever its kind, judged by `accept`.
    #[cfg(feature = "capi")]
    pub(crate) fn source(&self, index: usize, accept: Accept) -> Option<Source<'_>> {
        (index < self.source_count()).then_some(Source {
            object: self,
            index,
            accept,
        })
    }
}

impl<'a> Source<'a> {
    /// The contents object of the source, None for the implied one.
    fn contents_object(&self) -> Option<&'a ContentsObject> {
        self.object.contents().get(self.index)
    }

    /// The bit of [`Accept`] of the kind of the source.
    pub(crate) fn kind(&self) -> Accept {
        match self.location() {
            SourceLocation::File(_) | SourceLocation::NoFile => Accept::FILE,
            SourceLocation::Url(_) => Accept::URL,
            SourceLocation::Literal(_) => Accept::LITERAL,
        }
    }

    /// The number of the contents object of the source, counting from 0,
    /// and 0 for the implied one.
    pub fn index(&self) -> usize {
        self.index
    }

    /// Whether this is the source the specification implies for a regular
    /// file without contents objects.
    pub fn is_implied(&self) -> bool {
        self.contents_object().is_none()
    }

    /// Where the data is. A contents object that names no place, `{}`, has
    /// it in the file of the object's own name, as the implied source has.
    /// The root's own name is no file, see [`SourceLocation::NoFile`].
    pub fn location(&self) -> SourceLocation<'a> {
        let name = self.object.name();
        let own = if name.is_root() {
            SourceLocation::NoFile
        } else {
            SourceLocation::File(name.as_file_path())
        };
        match self.contents_object().map(ContentsObject::location) {
            None | Some(ContentsLocation::Implied) => own,
            Some(ContentsLocation::File(path)) => SourceLocation::File(path),
            Some(ContentsLocation::Url(url)) => SourceLocation::Url(url),
            Some(ContentsLocation::Literal(literal)) => SourceLocation::Literal(literal),
        }
    }

    /// Why the consumer can't take the source, as the [`Accept`] it was
    /// handed out for judges it: the first that applies, in the order of
    /// [`Refused`]. None where it can.
    pub fn refused(&self) -> Option<Refused> {
        self.refused_with(&self.plan())
    }

    /// The same, for a caller that has the plan of the source, `plan`,
    /// already.
    pub(crate) fn refused_with(&self, plan: &SourcePlan) -> Option<Refused> {
        let accept = self.accept;
        let location = self.location();
        if let SourceLocation::Url(url) = location {
            let scheme = |scheme: &&str| {
                url.get(..scheme.len())
                    .is_some_and(|start| start.eq_ignore_ascii_case(scheme))
            };
            if !URL_SCHEMES.iter().any(scheme) && !accept.contains(Accept::URL_OTHER) {
                return Some(Refused::UrlScheme);
            }
        }
        if self
            .encoding()
            .is_some_and(|encoding| encoding.eq_ignore_ascii_case(IDENTITY_ENCODING))
        {
            return Some(Refused::IdentityEncoding);
        }
        if location == SourceLocation::NoFile {
            return Some(Refused::NoFile);
        }
        if let Some(encoding) = self.encoding() {
            let taken = match Accept::from_encoding(encoding) {
                Some(bit) => accept.contains(bit),
                None => accept.contains(Accept::ENCODING_OTHER),
            };
            if !taken {
                return Some(Refused::Encoding);
            }
        }
        let client = |name: &str| {
            CLIENT_HEADER_FIELDS
                .iter()
                .any(|field| field.eq_ignore_ascii_case(name))
        };
        if self.http_headers().any(|(name, _)| client(name)) {
            return Some(Refused::ClientHeaderField);
        }
        let literal = matches!(location, SourceLocation::Literal(_));
        if !literal && !plan.has_hash() && !accept.contains(Accept::UNVERIFIABLE) {
            return Some(Refused::Unverifiable);
        }
        if (plan.range && !literal && !accept.contains(Accept::RANGE)) || (plan.cut && !accept.contains(Accept::CUT)) {
            return Some(Refused::Part);
        }
        match location {
            SourceLocation::Literal(bytes) if !plan.reads_inside(bytes.len() as u64) => Some(Refused::ShortLiteral),
            _ => None,
        }
    }

    /// The header fields of the HTTP requests for the data at the URL, in
    /// the order of the manifest. A source of another kind has none.
    pub fn http_headers(&self) -> impl ExactSizeIterator<Item = (&'a str, &'a str)> {
        let headers: &'a [(String, WipedString)] = match (self.location(), self.contents_object()) {
            (SourceLocation::Url(_), Some(contents)) => &contents.http_headers,
            _ => &[],
        };
        headers.iter().map(|(name, value)| (name.as_str(), value.as_str()))
    }

    /// The encoding the data is stored in, an HTTP content coding.
    pub fn encoding(&self) -> Option<&'a str> {
        self.contents_object().and_then(ContentsObject::encoding)
    }

    /// The size of the data as it is stored.
    pub fn encoded_size(&self) -> Option<u64> {
        self.contents_object().and_then(ContentsObject::encoded_size)
    }

    /// The hash of the data as it is stored.
    pub fn encoded_sha256(&self) -> Option<Sha256> {
        self.contents_object().and_then(ContentsObject::encoded_sha256)
    }

    /// The size of all of the decoded data, of which the data of the file
    /// object can be a part.
    pub fn original_size(&self) -> Option<u64> {
        self.contents_object().and_then(ContentsObject::original_size)
    }

    /// The hash of all of the decoded data.
    pub fn original_sha256(&self) -> Option<Sha256> {
        self.contents_object().and_then(ContentsObject::original_sha256)
    }

    /// Where the data of the file object starts in the decoded data, and
    /// so in the file where the data is stored as it is.
    pub fn offset(&self) -> u64 {
        self.contents_object().map_or(0, ContentsObject::offset)
    }

    /// How to take the data from the source, see [`SourcePlan`].
    pub fn plan(&self) -> SourcePlan {
        let offset = self.offset();
        let (size, sha256) = (self.object.size(), self.object.sha256());
        let literal = match self.location() {
            SourceLocation::Literal(literal) => Some(literal.len() as u64),
            _ => None,
        };
        let plan = if self.encoding().is_some() {
            SourcePlan {
                range: false,
                cut: Source::cuts(offset, self.original_size(), size, sha256.is_some()),
                stored_offset: 0,
                stored_size: self.encoded_size().or(literal),
                stored_sha256: self.encoded_sha256(),
                decoded_size: self.original_size(),
                decoded_sha256: self.original_sha256(),
                cut_offset: offset,
                data_size: size,
                data_sha256: sha256,
            }
        } else if let (None, None, Some(whole)) = (sha256, literal, self.original_sha256()) {
            // A part with only the hash of all of it is read whole, so that
            // what is read can be checked.
            SourcePlan {
                range: false,
                cut: Source::cuts(offset, self.original_size(), size, false),
                stored_offset: 0,
                stored_size: self.original_size(),
                stored_sha256: Some(whole),
                decoded_size: None,
                decoded_sha256: None,
                cut_offset: offset,
                data_size: size,
                data_sha256: None,
            }
        } else {
            // The data is read, and checked against what covers it.
            let total = self.original_size().or(literal);
            let data_size = size.or_else(|| literal.map(|len| len.saturating_sub(offset)));
            let whole = offset == 0 && total.is_some() && data_size.is_none_or(|size| Some(size) == total);
            let whole_sha256 = self.original_sha256().filter(|_| whole);
            SourcePlan {
                range: Source::is_part(offset, total, data_size),
                cut: false,
                stored_offset: offset,
                stored_size: data_size,
                stored_sha256: whole_sha256.or(sha256),
                decoded_size: None,
                decoded_sha256: None,
                cut_offset: 0,
                data_size,
                data_sha256: sha256,
            }
        };
        SourcePlan::with_each_hash_once(plan)
    }

    /// Whether data that starts at `offset` and is `size` long is known to
    /// be a part of what is `total` long: it starts past 0, or `total` is
    /// known and larger.
    fn is_part(offset: u64, total: Option<u64>, size: Option<u64>) -> bool {
        offset > 0 || matches!((total, size), (Some(total), Some(size)) if total > size)
    }

    /// Whether a plan that reads all of what is `total` long cuts the data
    /// that starts at `offset` and is `size` long out of it. It does where
    /// the data is known to be a part, and, where no hash of the data
    /// checks it, `data_sha256`, wherever it is not known to be all of it:
    /// unless it starts at 0 and reaches to the end, or is as long as
    /// `total`.
    fn cuts(offset: u64, total: Option<u64>, size: Option<u64>, data_sha256: bool) -> bool {
        let whole = offset == 0 && size.is_none_or(|size| total == Some(size));
        Source::is_part(offset, total, size) || (!whole && !data_sha256)
    }
}

impl SourcePlan {
    /// The plan with each hash in it once: in the stored bytes where it is
    /// theirs, else in the data, which a consumer that does not decode
    /// in-process checks, else in the decoded bytes.
    fn with_each_hash_once(mut plan: SourcePlan) -> SourcePlan {
        if plan.data_sha256.is_some() && plan.data_sha256 == plan.stored_sha256 {
            plan.data_sha256 = None;
        }
        if plan.decoded_sha256.is_some()
            && (plan.decoded_sha256 == plan.stored_sha256 || plan.decoded_sha256 == plan.data_sha256)
        {
            plan.decoded_sha256 = None;
        }
        plan
    }
}

impl fmt::Debug for Source<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Source")
            .field("object", &self.object.name())
            .field("index", &self.index)
            .field("location", &self.location())
            .field("accept", &self.accept)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{manifest, name, path, read_whole, HELLO};
    use crate::NameBuf;

    /// Every kind of source.
    const KINDS: Accept = Accept(Accept::FILE.0 | Accept::URL.0 | Accept::LITERAL.0);

    /// The file object of the record `record`, as a reader reads it and
    /// fills it in.
    fn object(record: &str) -> FileObject {
        let mut objects = read_whole(&manifest(&[record]))
            .unwrap_or_else(|e| panic!("{}: {}", record, e))
            .objects;
        objects.pop().unwrap()
    }

    /// The one source of `object` of the kinds in `accept`.
    fn only(object: &FileObject, accept: Accept) -> Source<'_> {
        let sources: Vec<Source<'_>> = object.sources(accept).collect();
        assert_eq!(sources.len(), 1, "{:?}", sources);
        sources[0]
    }

    /// A plan that reads `stored`, `stored_offset` and `stored_size`, and
    /// checks it against `stored_sha256`, which decodes nothing and cuts
    /// nothing out.
    fn read_as_it_is(range: bool, stored: (u64, Option<u64>), stored_sha256: Option<Sha256>) -> SourcePlan {
        SourcePlan {
            range,
            cut: false,
            stored_offset: stored.0,
            stored_size: stored.1,
            stored_sha256,
            decoded_size: None,
            decoded_sha256: None,
            cut_offset: 0,
            data_size: stored.1,
            data_sha256: None,
        }
    }

    /// The source a regular file without contents objects has, the file of
    /// its own name, and the sources of `{}`, which names the same file.
    /// Objects of other types have sources only where they have contents
    /// objects. The root's own name is no file.
    #[test]
    fn implied_sources() {
        let hello = HELLO.parse().ok();
        let o = object(&format!(r#"{{"name":"x","size":5,"sha256":"{}"}}"#, HELLO));
        let source = only(&o, Accept::FILE);
        let (x, y) = (path("x"), path("y"));
        assert!(source.is_implied());
        assert_eq!(source.index(), 0);
        assert_eq!(source.location(), SourceLocation::File(x.as_file_path()));
        assert_eq!(source.offset(), 0);
        assert_eq!(
            (source.encoding(), source.encoded_size(), source.encoded_sha256()),
            (None, None, None)
        );
        assert_eq!((source.original_size(), source.original_sha256()), (None, None));
        assert_eq!(source.http_headers().len(), 0);
        assert_eq!(source.plan(), read_as_it_is(false, (0, Some(5)), hello));
        assert_eq!(source.refused(), None);
        // A consumer that takes no files gets none.
        assert_eq!(o.sources(Accept::URL | Accept::LITERAL).count(), 0);
        assert_eq!(o.sources(Accept::NONE).count(), 0);
        // Without a hash nothing covers it.
        let bare = object(r#"{"name":"x"}"#);
        let source = only(&bare, Accept::FILE);
        assert_eq!(source.plan(), read_as_it_is(false, (0, None), None));
        assert_eq!(source.refused(), Some(Refused::Unverifiable));
        assert_eq!(only(&bare, Accept::FILE | Accept::UNVERIFIABLE).refused(), None);

        // {} names the file of the object's own name too, as a source of
        // its own.
        let o = object(&format!(
            r#"{{"name":"x","sha256":"{}","contents":[{{}},{{"file":"y"}},{{}}]}}"#,
            HELLO
        ));
        let sources: Vec<Source<'_>> = o.sources(KINDS).collect();
        let listed: Vec<(usize, bool, SourceLocation<'_>)> = sources
            .iter()
            .map(|source| (source.index(), source.is_implied(), source.location()))
            .collect();
        assert_eq!(
            listed,
            [
                (0, false, SourceLocation::File(x.as_file_path())),
                (1, false, SourceLocation::File(y.as_file_path())),
                (2, false, SourceLocation::File(x.as_file_path())),
            ]
        );
        assert!(sources.iter().all(|source| source.refused().is_none()));

        // A directory, a symbolic link, a device and the like without
        // contents objects have no data, and no source. A symbolic link has
        // its target as a literal.
        for record in [
            r#"{"name":"x","type":"dir"}"#,
            r#"{"name":"x","type":"fifo"}"#,
            r#"{"name":"x","type":"chr","major":1,"minor":3}"#,
        ] {
            assert_eq!(object(record).sources(Accept::ALL).count(), 0, "{}", record);
        }
        let mut link = FileObject::new(name("x"));
        link.set_inode_type(InodeType::Symlink);
        assert_eq!(link.sources(Accept::ALL).count(), 0);
        let link = object(r#"{"name":"x","type":"lnk","contents":[{"literal":"YQ=="}]}"#);
        let source = only(&link, Accept::ALL);
        assert_eq!(source.location(), SourceLocation::Literal(b"a"));
        assert_eq!(source.refused(), None);

        // The root names the directory of the manifest, which is no file.
        // A reader refuses contents objects on it, but a caller can give
        // it one.
        let mut root = FileObject::new(NameBuf::default());
        root.set_inode_type(InodeType::Directory);
        assert_eq!(root.sources(Accept::ALL).count(), 0);
        root.add_contents_object(ContentsObject::default());
        let source = only(&root, Accept::ALL);
        assert_eq!(source.location(), SourceLocation::NoFile);
        assert_eq!(source.refused(), Some(Refused::NoFile));
        let root = FileObject::new(NameBuf::default());
        assert_eq!(only(&root, Accept::ALL).refused(), Some(Refused::NoFile));
    }

    /// The sources of the kinds a consumer takes come in the order of the
    /// manifest, each with the number of its contents object.
    #[test]
    fn kinds_in_manifest_order() {
        let o = object(&format!(
            r#"{{"name":"x","sha256":"{}","contents":[{{"file":"a"}},{{"url":"https://example.com/x"}},{{"literal":"aGVsbG8="}},{{}},{{"url":"http://example.com/y"}}]}}"#,
            HELLO
        ));
        let indexes = |accept: Accept| o.sources(accept).map(|source| source.index()).collect::<Vec<_>>();
        assert_eq!(indexes(KINDS), [0, 1, 2, 3, 4]);
        assert_eq!(indexes(Accept::FILE), [0, 3]);
        assert_eq!(indexes(Accept::URL), [1, 4]);
        assert_eq!(indexes(Accept::LITERAL), [2]);
        assert_eq!(indexes(Accept::FILE | Accept::LITERAL), [0, 2, 3]);
        assert!(indexes(Accept::UNVERIFIABLE | Accept::RANGE | Accept::GZIP).is_empty());
        let source = o.sources(Accept::URL).next().unwrap();
        assert_eq!(source.location(), SourceLocation::Url("https://example.com/x"));
        assert!(!source.is_implied());
    }

    /// The plan of each row of the table, and where the data is known to
    /// be a part and where it is not.
    #[test]
    fn plans() {
        let hello: Sha256 = HELLO.parse().unwrap();
        let (part, start, encoded) = (Sha256::digest(b"ll"), Sha256::digest(b"he"), Sha256::digest(b"gz"));
        let cases = [
            // An encoded part: read all of it, check it, decode it, check all
            // of that, cut the data out and check it.
            (
                format!(
                    r#"{{"name":"x","size":2,"sha256":"{}","contents":[{{"file":"a","encoding":"gzip","encodedSize":25,"encodedSha256":"{}","originalSize":5,"originalSha256":"{}","offset":2}}]}}"#,
                    part, encoded, hello
                ),
                SourcePlan {
                    range: false,
                    cut: true,
                    stored_offset: 0,
                    stored_size: Some(25),
                    stored_sha256: Some(encoded),
                    decoded_size: Some(5),
                    decoded_sha256: Some(hello),
                    cut_offset: 2,
                    data_size: Some(2),
                    data_sha256: Some(part),
                },
            ),
            // All of the decoded data: its hash is that of the data, which
            // is checked once, as the data.
            (
                format!(
                    r#"{{"name":"x","contents":[{{"url":"https://example.com/x","encoding":"zstd","encodedSha256":"{}","originalSize":5,"originalSha256":"{}"}}]}}"#,
                    encoded, hello
                ),
                SourcePlan {
                    range: false,
                    cut: false,
                    stored_offset: 0,
                    stored_size: None,
                    stored_sha256: Some(encoded),
                    decoded_size: Some(5),
                    decoded_sha256: None,
                    cut_offset: 0,
                    data_size: Some(5),
                    data_sha256: Some(hello),
                },
            ),
            // An encoded literal is all of what is stored.
            (
                r#"{"name":"x","contents":[{"literal":"Z3o=","encoding":"gzip","originalSize":3,"offset":1}]}"#.into(),
                SourcePlan {
                    range: false,
                    cut: true,
                    stored_offset: 0,
                    stored_size: Some(2),
                    stored_sha256: None,
                    decoded_size: Some(3),
                    decoded_sha256: None,
                    cut_offset: 1,
                    data_size: Some(2),
                    data_sha256: None,
                },
            ),
            // An unencoded part with a hash of its own: read just the part,
            // and check it against that.
            (
                format!(
                    r#"{{"name":"x","size":2,"sha256":"{}","contents":[{{"file":"a","originalSize":5,"originalSha256":"{}","offset":2}}]}}"#,
                    part, hello
                ),
                read_as_it_is(true, (2, Some(2)), Some(part)),
            ),
            // All of an unencoded file, whose hash is that of the object.
            (
                format!(
                    r#"{{"name":"x","contents":[{{"file":"a","originalSize":5,"originalSha256":"{}"}}]}}"#,
                    hello
                ),
                read_as_it_is(false, (0, Some(5)), Some(hello)),
            ),
            // A literal is read as it is, and needs no hash: the manifest
            // carries it.
            (
                r#"{"name":"x","contents":[{"literal":"aGVsbG8="}]}"#.into(),
                read_as_it_is(false, (0, Some(5)), None),
            ),
            (
                r#"{"name":"x","size":2,"contents":[{"literal":"aGVsbG8=","offset":2}]}"#.into(),
                read_as_it_is(true, (2, Some(2)), None),
            ),
            (
                format!(
                    r#"{{"name":"x","size":2,"sha256":"{}","contents":[{{"literal":"aGVsbG8=","offset":2}}]}}"#,
                    part
                ),
                read_as_it_is(true, (2, Some(2)), Some(part)),
            ),
            (
                format!(
                    r#"{{"name":"x","contents":[{{"literal":"aGVsbG8=","originalSha256":"{}"}}]}}"#,
                    hello
                ),
                read_as_it_is(false, (0, Some(5)), Some(hello)),
            ),
            // An unencoded part with no hash of its own but that of all of
            // it: read all of it, check it, and cut the part out.
            (
                format!(
                    r#"{{"name":"x","size":2,"contents":[{{"file":"a","originalSize":5,"originalSha256":"{}","offset":2}}]}}"#,
                    hello
                ),
                SourcePlan {
                    range: false,
                    cut: true,
                    stored_offset: 0,
                    stored_size: Some(5),
                    stored_sha256: Some(hello),
                    decoded_size: None,
                    decoded_sha256: None,
                    cut_offset: 2,
                    data_size: Some(2),
                    data_sha256: None,
                },
            ),
            // The same where the size of all of it is not known. The data
            // is not known to be all of it, and no hash of the data would
            // find more, so it is cut out all the same.
            (
                format!(
                    r#"{{"name":"x","size":2,"contents":[{{"file":"a","originalSha256":"{}"}}]}}"#,
                    hello
                ),
                SourcePlan {
                    range: false,
                    cut: true,
                    stored_offset: 0,
                    stored_size: None,
                    stored_sha256: Some(hello),
                    decoded_size: None,
                    decoded_sha256: None,
                    cut_offset: 0,
                    data_size: Some(2),
                    data_sha256: None,
                },
            ),
            // So is the data of an encoded source without a hash of its own.
            (
                format!(
                    r#"{{"name":"x","size":2,"contents":[{{"file":"a","encoding":"gzip","originalSha256":"{}"}}]}}"#,
                    hello
                ),
                SourcePlan {
                    range: false,
                    cut: true,
                    stored_offset: 0,
                    stored_size: None,
                    stored_sha256: None,
                    decoded_size: None,
                    decoded_sha256: Some(hello),
                    cut_offset: 0,
                    data_size: Some(2),
                    data_sha256: None,
                },
            ),
            // One with a hash of its own is cut only where it is known to be
            // a part: the hash finds more where it isn't.
            (
                format!(
                    r#"{{"name":"x","size":2,"sha256":"{}","contents":[{{"file":"a","encoding":"gzip"}}]}}"#,
                    start
                ),
                SourcePlan {
                    range: false,
                    cut: false,
                    stored_offset: 0,
                    stored_size: None,
                    stored_sha256: None,
                    decoded_size: None,
                    decoded_sha256: None,
                    cut_offset: 0,
                    data_size: Some(2),
                    data_sha256: Some(start),
                },
            ),
            // Data that starts at 0 and reaches to the end is all of it.
            (
                format!(
                    r#"{{"name":"x","contents":[{{"file":"a","originalSha256":"{}"}}]}}"#,
                    hello
                ),
                read_as_it_is(false, (0, None), Some(hello)),
            ),
            // No hash at all: read just the part.
            (
                r#"{"name":"x","size":2,"contents":[{"file":"a","originalSize":5,"offset":2}]}"#.into(),
                read_as_it_is(true, (2, Some(2)), None),
            ),
            // Data that is not known to be a part is not flagged: it starts
            // at 0, and nothing says how long all of it is.
            (
                format!(
                    r#"{{"name":"x","size":5,"sha256":"{}","contents":[{{"file":"a"}}]}}"#,
                    hello
                ),
                read_as_it_is(false, (0, Some(5)), Some(hello)),
            ),
            (
                r#"{"name":"x","contents":[{"url":"https://example.com/x"}]}"#.into(),
                read_as_it_is(false, (0, None), None),
            ),
        ];
        for (record, expected) in cases {
            let o = object(&record);
            let source = only(&o, KINDS);
            let plan = source.plan();
            assert_eq!(plan, expected, "{}", record);
            // The data starts at the offset in the decoded data.
            assert_eq!(plan.stored_offset + plan.cut_offset, source.offset(), "{}", record);
            // Each hash is in the plan once, and decoded_* only for an
            // encoded source.
            let hashes: Vec<Sha256> = [plan.stored_sha256, plan.decoded_sha256, plan.data_sha256]
                .into_iter()
                .flatten()
                .collect();
            for hash in &hashes {
                assert_eq!(hashes.iter().filter(|other| *other == hash).count(), 1, "{}", record);
            }
            if source.encoding().is_none() {
                assert_eq!((plan.decoded_size, plan.decoded_sha256), (None, None), "{}", record);
            }
            assert!(!(plan.range && plan.cut), "{}", record);
        }
    }

    /// What a source says of itself: where it is, how it is stored, and the
    /// header fields of a URL, which a source of another kind has none of.
    #[test]
    fn facts() {
        let (hello, encoded) = (HELLO.parse().ok(), Sha256::digest(b"gz"));
        let o = object(&format!(
            r#"{{"name":"x","size":2,"contents":[{{"url":"https://example.com/x","httpHeaders":{{"X-B":"2","Authorization":"Bearer t"}},"encoding":"GZIP","encodedSize":25,"encodedSha256":"{}","originalSize":5,"originalSha256":"{}","offset":3}}]}}"#,
            encoded, HELLO
        ));
        let source = only(&o, Accept::ALL);
        assert_eq!(source.location(), SourceLocation::Url("https://example.com/x"));
        let headers: Vec<(&str, &str)> = source.http_headers().collect();
        assert_eq!(headers, [("X-B", "2"), ("Authorization", "Bearer t")]);
        assert_eq!(source.encoding(), Some("gzip"));
        assert_eq!(
            (source.encoded_size(), source.encoded_sha256()),
            (Some(25), Some(encoded))
        );
        assert_eq!((source.original_size(), source.original_sha256()), (Some(5), hello));
        assert_eq!(source.offset(), 3);
        assert_eq!(source.refused(), None);
        // Header fields go with a URL alone. A caller can give them to a
        // contents object of another kind, which a reader and a writer
        // refuse, and its source has none.
        let mut headed = ContentsObject::new(ContentsLocation::File(path("a")));
        headed.add_http_header("Host".into(), "example.com".into());
        let mut o = FileObject::new(name("x"));
        o.set_sha256(hello);
        o.add_contents_object(headed);
        let source = only(&o, Accept::ALL);
        assert_eq!(source.http_headers().len(), 0);
        assert_eq!(source.refused(), None);
    }

    /// A literal that does not hold the bytes its plan reads is refused to
    /// every consumer: the object was given a size larger than the
    /// literal, the contents object an offset past its end, or an encoded
    /// size larger than it. A reader refuses each of them.
    #[test]
    fn short_literals() {
        let mut o = object(r#"{"name":"x","contents":[{"literal":"aGVsbG8="}]}"#);
        assert_eq!(only(&o, Accept::ALL).refused(), None);
        o.set_size(Some(100));
        let source = only(&o, Accept::ALL);
        assert_eq!(source.plan().stored_size, Some(100));
        assert_eq!(source.refused(), Some(Refused::ShortLiteral));
        // The data from the offset on, as long as the object is, has to
        // fit, and an empty part at the very end does.
        let made = |offset: u64, size: Option<u64>| {
            let mut contents = ContentsObject::new(ContentsLocation::Literal(b"hello".to_vec()));
            contents.set_offset(offset);
            let mut o = FileObject::new(NameBuf::new("x").unwrap());
            o.set_contents(vec![contents]);
            o.set_size(size);
            o
        };
        for (offset, size, refused) in [
            (0, None, None),
            (0, Some(5), None),
            (1, Some(4), None),
            (1, None, None),
            (5, None, None),
            (5, Some(0), None),
            (1, Some(5), Some(Refused::ShortLiteral)),
            (5, Some(1), Some(Refused::ShortLiteral)),
            (6, None, Some(Refused::ShortLiteral)),
            (6, Some(0), Some(Refused::ShortLiteral)),
            (u64::MAX, Some(1), Some(Refused::ShortLiteral)),
        ] {
            let o = made(offset, size);
            assert_eq!(only(&o, Accept::ALL).refused(), refused, "{} {:?}", offset, size);
        }
        // An encoded literal is read from its start, as many bytes as it is
        // said to have stored.
        let mut o = object(r#"{"name":"x","contents":[{"literal":"aGVsbG8=","encoding":"gzip"}]}"#);
        assert_eq!(only(&o, Accept::ALL).refused(), None);
        o.contents_mut()[0].set_encoded_size(Some(6));
        assert_eq!(only(&o, Accept::ALL).refused(), Some(Refused::ShortLiteral));
        o.contents_mut()[0].set_encoded_size(Some(4));
        assert_eq!(only(&o, Accept::ALL).refused(), None);
        // The other refusals come first.
        o.contents_mut()[0].set_encoded_size(Some(6));
        assert_eq!(only(&o, Accept::LITERAL).refused(), Some(Refused::Encoding));
    }

    /// Each refusal, where it applies first, and the bit that waives it
    /// where one does.
    #[test]
    fn refusals() {
        let (hello, ll) = (HELLO, Sha256::digest(b"ll"));
        let takes = KINDS;
        let all_but_other = Accept(Accept::ALL.0 & !Accept::ENCODING_OTHER.0);
        let cases: [(String, Accept, Option<Refused>); 37] = [
            // A URL of another scheme than http and https, which URL_OTHER
            // waives. The schemes are those of the specification, in any
            // case.
            (format!(r#"{{"url":"ftp://example.com/x"}}],"sha256":"{}""#, hello), takes, Some(Refused::UrlScheme)),
            (format!(r#"{{"url":"https:example.com/x"}}],"sha256":"{}""#, hello), takes, Some(Refused::UrlScheme)),
            (format!(r#"{{"url":"httpx://example.com/x"}}],"sha256":"{}""#, hello), takes, Some(Refused::UrlScheme)),
            (format!(r#"{{"url":"ftp://example.com/x"}}],"sha256":"{}""#, hello), takes | Accept::URL_OTHER, None),
            (format!(r#"{{"url":"http://example.com/x"}}],"sha256":"{}""#, hello), takes, None),
            (format!(r#"{{"url":"HTTPS://example.com/x"}}],"sha256":"{}""#, hello), takes, None),
            (format!(r#"{{"url":"HTTP://example.com/x"}}],"sha256":"{}""#, hello), takes, None),
            (format!(r#"{{"url":"Https://example.com/x"}}],"sha256":"{}""#, hello), takes, None),
            // The encoding identity, which nothing waives.
            (format!(r#"{{"file":"a","encoding":"identity"}}],"sha256":"{}""#, hello), Accept::ALL, Some(Refused::IdentityEncoding)),
            // An encoding whose bit is not taken, which nothing else waives,
            // and one without a bit, which ENCODING_OTHER waives.
            (format!(r#"{{"file":"a","encoding":"gzip"}}],"sha256":"{}""#, hello), takes, Some(Refused::Encoding)),
            (
                format!(r#"{{"file":"a","encoding":"gzip"}}],"sha256":"{}""#, hello),
                takes | Accept::ENCODING_OTHER,
                Some(Refused::Encoding),
            ),
            (format!(r#"{{"file":"a","encoding":"gzip"}}],"sha256":"{}""#, hello), takes | Accept::GZIP, None),
            (format!(r#"{{"file":"a","encoding":"zstd"}}],"sha256":"{}""#, hello), takes | Accept::GZIP, Some(Refused::Encoding)),
            (format!(r#"{{"file":"a","encoding":"xz"}}],"sha256":"{}""#, hello), all_but_other, Some(Refused::Encoding)),
            (format!(r#"{{"file":"a","encoding":"xz"}}],"sha256":"{}""#, hello), takes | Accept::ENCODING_OTHER, None),
            // A header field the HTTP client sets, in any case, which
            // nothing waives.
            (
                format!(r#"{{"url":"https://example.com/x","httpHeaders":{{"range":"bytes=0-1"}}}}],"sha256":"{}""#, hello),
                Accept::ALL,
                Some(Refused::ClientHeaderField),
            ),
            (
                format!(r#"{{"url":"https://example.com/x","httpHeaders":{{"X-A":"1","Host":"a"}}}}],"sha256":"{}""#, hello),
                Accept::ALL,
                Some(Refused::ClientHeaderField),
            ),
            (
                format!(
                    r#"{{"url":"https://example.com/x","httpHeaders":{{"Authorization":"Bearer t","Accept":"*/*"}}}}],"sha256":"{}""#,
                    hello
                ),
                takes,
                None,
            ),
            // Nothing covers it, which UNVERIFIABLE waives. A literal is
            // covered by the manifest that carries it.
            (r#"{"file":"a"}]"#.into(), takes, Some(Refused::Unverifiable)),
            (r#"{"url":"https://example.com/x"}]"#.into(), takes, Some(Refused::Unverifiable)),
            (
                r#"{"url":"https://example.com/x","encoding":"gzip"}]"#.into(),
                takes | Accept::GZIP,
                Some(Refused::Unverifiable),
            ),
            (r#"{"file":"a"}]"#.into(), takes | Accept::UNVERIFIABLE, None),
            (r#"{"literal":"aGVsbG8="}]"#.into(), takes, None),
            // A part that needs RANGE or CUT, each of which waives what
            // needs it. A literal needs no RANGE.
            (
                format!(r#"{{"file":"a","originalSize":5,"offset":2}}],"size":2,"sha256":"{}""#, ll),
                takes,
                Some(Refused::Part),
            ),
            (
                format!(r#"{{"file":"a","originalSize":5,"offset":2}}],"size":2,"sha256":"{}""#, ll),
                takes | Accept::CUT,
                Some(Refused::Part),
            ),
            (
                format!(r#"{{"file":"a","originalSize":5,"offset":2}}],"size":2,"sha256":"{}""#, ll),
                takes | Accept::RANGE,
                None,
            ),
            (
                format!(r#"{{"file":"a","originalSize":5,"originalSha256":"{}","offset":2}}],"size":2"#, hello),
                takes,
                Some(Refused::Part),
            ),
            (
                format!(r#"{{"file":"a","originalSize":5,"originalSha256":"{}","offset":2}}],"size":2"#, hello),
                takes | Accept::RANGE,
                Some(Refused::Part),
            ),
            (
                format!(r#"{{"file":"a","originalSize":5,"originalSha256":"{}","offset":2}}],"size":2"#, hello),
                takes | Accept::CUT,
                None,
            ),
            (r#"{"literal":"aGVsbG8=","offset":2}],"size":2"#.into(), takes, None),
            // Data that is not known to be all of a file, which no hash of
            // its own checks, is cut out of it, also in an encoding.
            (
                format!(r#"{{"file":"a","originalSha256":"{}"}}],"size":2"#, hello),
                takes,
                Some(Refused::Part),
            ),
            (
                format!(r#"{{"file":"a","originalSha256":"{}"}}],"size":2"#, hello),
                takes | Accept::CUT,
                None,
            ),
            (
                format!(r#"{{"file":"a","encoding":"gzip","originalSha256":"{}"}}],"size":2"#, hello),
                takes | Accept::GZIP | Accept::RANGE,
                Some(Refused::Part),
            ),
            (
                format!(r#"{{"file":"a","encoding":"gzip","originalSha256":"{}"}}],"size":2"#, hello),
                takes | Accept::GZIP | Accept::CUT,
                None,
            ),
            (
                r#"{"literal":"Z3o=","encoding":"gzip","originalSize":3,"offset":1}],"size":2"#.into(),
                takes | Accept::GZIP,
                Some(Refused::Part),
            ),
            (
                r#"{"literal":"Z3o=","encoding":"gzip","originalSize":3,"offset":1}],"size":2"#.into(),
                takes | Accept::GZIP | Accept::CUT,
                None,
            ),
            // Where several apply, the first of them.
            (
                r#"{"url":"ftp://x","encoding":"identity","httpHeaders":{"TE":"x"},"originalSize":3,"offset":1}],"size":2"#
                    .into(),
                takes,
                Some(Refused::UrlScheme),
            ),
        ];
        for (contents, accept, refused) in cases {
            let record = format!(r#"{{"name":"x","contents":[{}}}"#, contents);
            let o = object(&record);
            assert_eq!(only(&o, accept).refused(), refused, "{} {:?}", record, accept);
        }
        // Each refusal comes before those after it, and goes once it is
        // waived.
        let o = object(
            r#"{"name":"x","size":2,"contents":[{"url":"ftp://x","encoding":"identity","httpHeaders":{"TE":"x"},"originalSize":3,"offset":1}]}"#,
        );
        assert_eq!(
            only(&o, Accept::URL | Accept::URL_OTHER).refused(),
            Some(Refused::IdentityEncoding)
        );
        let o = object(
            r#"{"name":"x","size":2,"contents":[{"url":"https://x","encoding":"xz","httpHeaders":{"TE":"x"},"originalSize":3,"offset":1}]}"#,
        );
        assert_eq!(only(&o, Accept::URL).refused(), Some(Refused::Encoding));
        assert_eq!(
            only(&o, Accept::URL | Accept::ENCODING_OTHER).refused(),
            Some(Refused::ClientHeaderField)
        );
        let o = object(
            r#"{"name":"x","size":2,"contents":[{"url":"https://x","encoding":"xz","originalSize":3,"offset":1}]}"#,
        );
        let waived = Accept::URL | Accept::ENCODING_OTHER;
        assert_eq!(only(&o, waived).refused(), Some(Refused::Unverifiable));
        assert_eq!(only(&o, waived | Accept::UNVERIFIABLE).refused(), Some(Refused::Part));
        assert_eq!(only(&o, waived | Accept::UNVERIFIABLE | Accept::CUT).refused(), None);
    }

    /// The names of the refusals, which never change, and the bits of
    /// what a consumer takes, which are the numbers of C.
    #[test]
    fn names_and_bits() {
        let names = [
            (Refused::UrlScheme, "urlScheme"),
            (Refused::IdentityEncoding, "identityEncoding"),
            (Refused::NoFile, "noFile"),
            (Refused::Encoding, "encoding"),
            (Refused::ClientHeaderField, "clientHeaderField"),
            (Refused::Unverifiable, "unverifiable"),
            (Refused::Part, "part"),
            (Refused::ShortLiteral, "shortLiteral"),
        ];
        for (refused, name) in names {
            // A refusal added to the enum does not build without an arm
            // here.
            match refused {
                Refused::UrlScheme
                | Refused::IdentityEncoding
                | Refused::NoFile
                | Refused::Encoding
                | Refused::ClientHeaderField
                | Refused::Unverifiable
                | Refused::Part
                | Refused::ShortLiteral => assert_eq!(refused.as_str(), name),
            }
            assert_eq!(refused.to_string(), name);
        }
        let bits = [
            (Accept::FILE, 1 << 0),
            (Accept::URL, 1 << 1),
            (Accept::LITERAL, 1 << 2),
            (Accept::UNVERIFIABLE, 1 << 3),
            (Accept::RANGE, 1 << 4),
            (Accept::CUT, 1 << 5),
            (Accept::URL_OTHER, 1 << 6),
            (Accept::ENCODING_OTHER, 1 << 7),
            (Accept::GZIP, 1 << 16),
            (Accept::DEFLATE, 1 << 17),
            (Accept::BR, 1 << 18),
            (Accept::ZSTD, 1 << 19),
            (Accept::COMPRESS, 1 << 20),
            (Accept::DCB, 1 << 21),
            (Accept::DCZ, 1 << 22),
        ];
        let mut every = Accept::NONE;
        for (accept, bit) in bits {
            assert_eq!(accept.0, bit);
            every |= accept;
        }
        assert_eq!(every, Accept::ALL);
        assert!(Accept::ALL.contains(Accept::GZIP | Accept::FILE) && !Accept::FILE.contains(Accept::GZIP));
        assert!(Accept::NONE.contains(Accept::NONE) && Accept::FILE.contains(Accept::NONE));
        assert_eq!(Accept::default(), Accept::NONE);
        // Debug names the bits.
        assert_eq!(format!("{:?}", Accept::NONE), "Accept(NONE)");
        assert_eq!(format!("{:?}", Accept::GZIP | Accept::FILE), "Accept(FILE | GZIP)");
        let named: Vec<&str> = Accept::NAMES.iter().map(|&(name, _)| name).collect();
        assert_eq!(format!("{:?}", Accept::ALL), format!("Accept({})", named.join(" | ")));
        for (name, bit) in [
            ("gzip", Accept::GZIP),
            ("GZip", Accept::GZIP),
            ("deflate", Accept::DEFLATE),
            ("br", Accept::BR),
            ("zstd", Accept::ZSTD),
            ("compress", Accept::COMPRESS),
            ("dcb", Accept::DCB),
            ("dcz", Accept::DCZ),
        ] {
            assert_eq!(Accept::from_encoding(name), Some(bit), "{}", name);
        }
        for name in ["", "identity", "xz", "x-gzip", "gzip "] {
            assert_eq!(Accept::from_encoding(name), None, "{}", name);
        }
    }
}
