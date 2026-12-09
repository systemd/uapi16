// SPDX-License-Identifier: LGPL-2.1-or-later
//! Seeded cases of the gate, for the seeded tests of the reader of the
//! crate and of the reader of the C API: manifests that a seed makes up,
//! with signature objects of the mechanisms of a verifier and of others,
//! how a reader reads them, and the model of what it has to come to, from
//! the script alone.

use crate::testing::{Random, ROOT, TRAILER};
use crate::{ErrorKind, VerifyFlags, RECORD_SEPARATOR};

/// What the script of a case has a verifier say of a signature object: a
/// [`Verdict`](crate::Verdict) without its proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum VerdictKind {
    Verified,
    Declined,
    Bad,
}

/// How a reader of a seeded case has its signature objects judged: by a
/// verifier, or not at all, as it has no verifier.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Judging {
    Callback,
    Unjudged,
}

/// How a reader of a seeded case gets the manifest: from an input that
/// hands it over as the reader asks, or in pieces of up to `largest` bytes
/// and, where `blocks` says so, with errors of the kind WouldBlock now and
/// then, or fed by its caller in pieces of up to `largest` bytes.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Input {
    Whole,
    Pieces { largest: u64, blocks: bool },
    Fed { largest: u64 },
}

/// A seeded case: the signature objects of a manifest, each a mechanism
/// and the data that a [`Script`](crate::testing::Script) judges, and how
/// a reader reads it: who judges, the mechanisms of its verifier, the
/// flags, the most signature objects it takes, where that is set, and its
/// input.
#[derive(Debug)]
pub(crate) struct Case {
    pub(crate) signatures: Vec<(&'static str, &'static str)>,
    pub(crate) judging: Judging,
    pub(crate) mechanisms: &'static [&'static str],
    pub(crate) flags: VerifyFlags,
    pub(crate) max: Option<u64>,
    pub(crate) input: Input,
}

/// What a reader of a [`Case`] has to come to, from its script alone: the
/// kind of the error that ends it, if one does, what the error says past
/// its record where the gate makes it, and the signature objects the
/// verifier judges, each as "MECHANISM:DATA".
#[derive(Debug)]
pub(crate) struct Model {
    pub(crate) kind: Option<ErrorKind>,
    pub(crate) message: Option<String>,
    pub(crate) judged: Vec<String>,
}

/// What the gate of a reader counts of a mechanism of its verifier: how
/// many signature objects of it came, and how many of them got each
/// verdict that counted.
#[derive(Clone, Copy, Debug, Default)]
struct Tally {
    signatures: u64,
    verified: u64,
    declined: u64,
    bad: u64,
}

/// A manifest of a [`Case`]: its bytes, where its signed part ends, at the
/// record separator of the first signature object or of the trailer,
/// where the text of that first signature object ends, if there is one,
/// and where the brace that closes the trailer is: cut in front of it, a
/// manifest has no trailer.
pub(crate) struct Manifest {
    pub(crate) bytes: Vec<u8>,
    pub(crate) signed_part: usize,
    pub(crate) first_signature: Option<usize>,
    pub(crate) brace: usize,
}

/// Records of nothing but whitespace, and one of nothing at all.
const BLANKS: [&[u8]; 4] = [b"\x1e", b"\x1e\n", b"\x1e \n", b"\x1e \t\r\n"];

/// Whitespace around the text of a record.
const AROUND: [&str; 6] = ["", "", "", " ", "\t\r", "\n "];

/// Appends a record of the JSON text `text` to `bytes`, with whitespace
/// around the text now and then, and returns where the text ends.
/// `behind` is the whitespace that may come behind the text.
fn record_with(bytes: &mut Vec<u8>, text: &str, behind: &[&str], random: &mut Random) -> usize {
    bytes.push(RECORD_SEPARATOR);
    bytes.extend_from_slice(AROUND[random.below(AROUND.len() as u64) as usize].as_bytes());
    bytes.extend_from_slice(text.as_bytes());
    let end = bytes.len();
    bytes.extend_from_slice(behind[random.below(behind.len() as u64) as usize].as_bytes());
    bytes.push(b'\n');
    end
}

/// Appends a record of the JSON text `text` to `bytes`, as [`record_with`]
/// does, with any whitespace behind the text.
fn record(bytes: &mut Vec<u8>, text: &str, random: &mut Random) -> usize {
    record_with(bytes, text, &AROUND, random)
}

/// Appends to `bytes` what a reader passes over between two records:
/// records of whitespace, objects of another media type, and one that only
/// looks like a signature object that verifies, as its media type is in
/// capital letters.
fn between(bytes: &mut Vec<u8>, random: &mut Random) {
    const OTHER: &str = r#"{"mediaType":"application/x-other"}"#;
    const LOOKALIKE: &str =
        r#"{"mediaType":"APPLICATION/VND.UAPI.16.SIGNATURE","mechanism":"pkcs7","data":"Z29vZA=="}"#;
    for _ in 0..random.below(3) {
        match random.below(4) {
            0 => {
                record(bytes, OTHER, random);
            }
            1 => {
                record(bytes, LOOKALIKE, random);
            }
            _ => bytes.extend_from_slice(BLANKS[random.below(4) as usize]),
        }
    }
}

/// The JSON text of a signature object of the mechanism `mechanism` with
/// the data `data`, in Base64, with its members in any order, and its
/// media type and its mechanism escaped now and then: the slash of the
/// media type, its first letter, the letter T of its key, and the first
/// letter of the mechanism.
fn signature_text(mechanism: &str, data: &str, random: &mut Random) -> String {
    const MEDIA_TYPES: [&str; 6] = [
        r#""mediaType":"application/vnd.uapi.16.signature""#,
        r#""mediaType":"application/vnd.uapi.16.signature""#,
        r#""mediaType":"application/vnd.uapi.16.signature""#,
        r#""mediaType":"application\/vnd.uapi.16.signature""#,
        r#""mediaType":"\u0061pplication/vnd.uapi.16.signature""#,
        r#""media\u0054ype":"application/vnd.uapi.16.signature""#,
    ];
    let mechanism = match random.below(4) {
        0 if !mechanism.is_empty() => {
            format!(r#""mechanism":"\u{:04x}{}""#, mechanism.as_bytes()[0], &mechanism[1..])
        }
        _ => format!(r#""mechanism":"{}""#, mechanism),
    };
    let data = match data {
        "good" => "Z29vZA==",
        "declined" => "ZGVjbGluZWQ=",
        "fail" => "ZmFpbA==",
        "block" => "YmxvY2s=",
        _ => "YmFk",
    };
    let mut members = [
        MEDIA_TYPES[random.below(6) as usize].to_string(),
        mechanism,
        format!(r#""data":"{}""#, data),
    ];
    for at in (1..members.len()).rev() {
        members.swap(at, random.below(at as u64 + 1) as usize);
    }
    format!("{{{}}}", members.join(","))
}

impl Case {
    pub(crate) fn random(random: &mut Random) -> Case {
        const MECHANISMS: [&[&str]; 8] = [
            &["pkcs7"],
            &["openpgp"],
            &["pkcs7", "openpgp"],
            &["openpgp", "pkcs7"],
            &["pkcs7", "x-other"],
            &["pkcs7", "pkcs7"],
            &["openpgp", "pkcs7", "openpgp"],
            &["", "pkcs7"],
        ];
        // Few signature objects mostly, and now and then more than a
        // reader takes.
        let count = match random.below(4) {
            0 => random.below(21),
            _ => random.below(5),
        };
        let signatures = (0..count)
            .map(|_| {
                let mechanism = match random.below(20) {
                    0..=7 => "pkcs7",
                    8..=13 => "openpgp",
                    14..=16 => "x-other",
                    17 => "",
                    _ => "PKCS7",
                };
                let data = match random.below(16) {
                    0 => "fail",
                    1 => "block",
                    2..=6 => "good",
                    7..=10 => "declined",
                    _ => "bad",
                };
                (mechanism, data)
            })
            .collect();
        let judging = match random.below(3) {
            0 | 1 => Judging::Callback,
            _ => Judging::Unjudged,
        };
        let mechanisms = MECHANISMS[random.below(MECHANISMS.len() as u64) as usize];
        let flags = match random.below(2) {
            0 => VerifyFlags::NONE,
            _ => VerifyFlags::EVERY_MECHANISM,
        };
        let max = match random.below(4) {
            0 => Some(random.below(21)),
            1 => Some(u64::MAX),
            _ => None,
        };
        let input = match random.below(4) {
            0 => Input::Whole,
            1 => Input::Pieces {
                largest: 1 + random.below(64),
                blocks: false,
            },
            2 => Input::Pieces {
                largest: 1 + random.below(64),
                blocks: true,
            },
            _ => Input::Fed {
                largest: 1 + random.below(64),
            },
        };
        Case {
            signatures,
            judging,
            mechanisms,
            flags,
            max,
            input,
        }
    }

    /// A manifest with the signature objects of the case: a root and up to
    /// two file objects in front of them and a trailer behind them, with
    /// what a reader passes over between them, and with the media types and
    /// the mechanisms escaped in the ways JSON has.
    pub(crate) fn manifest(&self, random: &mut Random) -> Manifest {
        const TRAILERS: [&str; 3] = [TRAILER, TRAILER, r#"{"mediaType":"application\/vnd.uapi.16.trailer"}"#];
        let mut bytes = Vec::new();
        if random.below(4) == 0 {
            bytes.extend_from_slice(BLANKS[random.below(4) as usize]);
        }
        record(&mut bytes, ROOT, random);
        for name in ["a", "b"].into_iter().take(random.below(3) as usize) {
            between(&mut bytes, random);
            record(&mut bytes, &format!(r#"{{"name":"{}"}}"#, name), random);
        }
        let (mut signed_part, mut first_signature) = (None, None);
        for &(mechanism, data) in &self.signatures {
            between(&mut bytes, random);
            let start = bytes.len();
            let end = record(&mut bytes, &signature_text(mechanism, data, random), random);
            if signed_part.is_none() {
                (signed_part, first_signature) = (Some(start), Some(end));
            }
        }
        between(&mut bytes, random);
        let signed_part = signed_part.unwrap_or(bytes.len());
        // Behind the trailer there is whitespace up to the newline that
        // ends its record, and nothing after that.
        let trailer = TRAILERS[random.below(3) as usize];
        let brace = record_with(&mut bytes, trailer, &AROUND[..5], random) - 1;
        Manifest {
            bytes,
            signed_part,
            first_signature,
            brace,
        }
    }

    /// The most signature objects a reader of the case takes.
    fn max(&self) -> u64 {
        self.max.unwrap_or(crate::DEFAULT_MAX_SIGNATURES)
    }

    /// The mechanisms of the verifier, each once, in their order.
    fn ours(&self) -> Vec<&'static str> {
        let mut ours = Vec::new();
        for &mechanism in self.mechanisms {
            if !ours.contains(&mechanism) {
                ours.push(mechanism);
            }
        }
        ours
    }

    /// The verdict a verifier of the case gives the signature object of
    /// the index `index`, by its data, and none where it fails.
    pub(crate) fn verdict(&self, index: usize) -> Option<VerdictKind> {
        match self.signatures[index].1 {
            "good" => Some(VerdictKind::Verified),
            "declined" => Some(VerdictKind::Declined),
            "fail" | "block" => None,
            _ => Some(VerdictKind::Bad),
        }
    }

    /// What a reader of the case has to come to: the end of the manifest
    /// only where it kept to the most signature objects it takes and the
    /// verdicts allow it, and else the error of the signature object past
    /// the most, of the verifier that failed, or of the trailer, unsigned
    /// before not verified. A verifier judges the signature objects of its
    /// mechanisms in their order, up to where their verdicts can't change
    /// the end any more.
    pub(crate) fn model(&self) -> Model {
        let ours = self.ours();
        let every = self.flags.contains(VerifyFlags::EVERY_MECHANISM);
        let mut verified = vec![false; ours.len()];
        let mut judged = Vec::new();
        for (index, &(mechanism, data)) in self.signatures.iter().enumerate() {
            if index as u64 >= self.max() {
                return Model {
                    kind: Some(ErrorKind::TooManySignatures),
                    message: Some(Case::too_many(self.max())),
                    judged,
                };
            }
            let Some(at) = ours.iter().position(|ours| *ours == mechanism) else {
                continue;
            };
            let wanted = match every {
                true => !verified[at],
                false => !verified.contains(&true),
            };
            if self.judging == Judging::Unjudged || !wanted {
                continue;
            }
            judged.push(format!("{}:{}", mechanism, data));
            if self.verdict(index).is_none() {
                return Model {
                    kind: Some(ErrorKind::Callback),
                    message: None,
                    judged,
                };
            }
            verified[at] |= wanted && data == "good";
        }
        let (kind, message) = self.end_with(|index| self.verdict(index)).unzip();
        Model { kind, message, judged }
    }

    /// What the error of a signature object past the most `max` that a
    /// reader takes says.
    fn too_many(max: u64) -> String {
        format!("the reader takes no more signature objects than {}", max)
    }

    /// What a reader of the case comes to once it read all of its signature
    /// objects, where `verdict` says which verdict each of them got, by its
    /// index, if one: the error of the signature object past the most the
    /// reader takes, where one comes, the end where the verdicts allow it
    /// or where the reader has no verifier, and else the error of the
    /// trailer, unsigned before not verified, with what it says past its
    /// record. A verdict counts where it can still change the end, as the
    /// gate counts it.
    fn end_with(&self, verdict: impl Fn(usize) -> Option<VerdictKind>) -> Option<(ErrorKind, String)> {
        if self.signatures.len() as u64 > self.max() {
            return Some((ErrorKind::TooManySignatures, Case::too_many(self.max())));
        }
        if self.judging == Judging::Unjudged {
            return None;
        }
        let ours = self.ours();
        let every = self.flags.contains(VerifyFlags::EVERY_MECHANISM);
        let mut tallies = vec![Tally::default(); ours.len()];
        let mut others = 0;
        for (index, &(mechanism, _)) in self.signatures.iter().enumerate() {
            let Some(at) = ours.iter().position(|ours| *ours == mechanism) else {
                others += 1;
                continue;
            };
            let wanted = match every {
                true => tallies[at].verified == 0,
                false => tallies.iter().all(|tally| tally.verified == 0),
            };
            let tally = &mut tallies[at];
            tally.signatures += 1;
            match verdict(index).filter(|_| wanted) {
                Some(VerdictKind::Verified) => tally.verified += 1,
                Some(VerdictKind::Declined) => tally.declined += 1,
                Some(VerdictKind::Bad) => tally.bad += 1,
                None => {}
            }
        }
        let named = |which: &[usize]| {
            let names: Vec<String> = which.iter().map(|&at| ours[at].escape_debug().to_string()).collect();
            match names.split_last() {
                Some((last, [])) => last.clone(),
                Some((last, rest)) => format!("{} or {}", rest.join(", "), last),
                None => String::new(),
            }
        };
        let missing: Vec<usize> = (0..ours.len()).filter(|&at| tallies[at].signatures == 0).collect();
        let unsigned = match every {
            true => !missing.is_empty(),
            false => missing.len() == ours.len(),
        };
        if unsigned {
            let mut message = format!("no signature object of {} came", named(&missing));
            match others {
                0 => {}
                1 => message.push_str(", and 1 of another mechanism did"),
                others => message.push_str(&format!(", and {} of other mechanisms did", others)),
            }
            return Some((ErrorKind::Unsigned, message));
        }
        let unverified: Vec<usize> = (0..ours.len()).filter(|&at| tallies[at].verified == 0).collect();
        let held = match every {
            true => unverified.is_empty(),
            false => unverified.len() < ours.len(),
        };
        if held {
            return None;
        }
        let mut message = format!("no signature object of {} verified: ", named(&unverified));
        let signed: Vec<usize> = unverified
            .iter()
            .copied()
            .filter(|&at| tallies[at].signatures > 0)
            .collect();
        for (i, &at) in signed.iter().enumerate() {
            let tally = tallies[at];
            if i > 0 {
                message.push_str("; ");
            }
            match unverified.len() {
                1 => message.push_str(&format!("{} came", tally.signatures)),
                _ => message.push_str(&format!("{} of {} came", tally.signatures, ours[at].escape_debug())),
            }
            if tally.bad > 0 {
                message.push_str(&format!(", {} bad", tally.bad));
            }
            if tally.declined > 0 {
                message.push_str(&format!(
                    ", {} declined (another key or algorithm, or good but not enough)",
                    tally.declined
                ));
            }
            let without = tally.signatures - tally.verified - tally.declined - tally.bad;
            if without > 0 {
                message.push_str(&format!(", {} without a verdict", without));
            }
        }
        Some((ErrorKind::NotVerified, message))
    }
}
