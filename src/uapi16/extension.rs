// SPDX-License-Identifier: LGPL-2.1-or-later
//! The fields that vendors add to the objects of a manifest: extension
//! fields, with an [`ExtensionName`] and an [`ExtensionValue`].
//!
//! The specification lets implementors define fields of their own, and has
//! them named in the style of `x<Vendor>Foobar`. A field of that form keeps
//! its value as JSON text, every token as it was written. Two values compare
//! by the equivalence of the specification: each value has a key, which is
//! the value in one form, and two values are equal where their keys are.

use std::borrow::Borrow;
use std::collections::{btree_map, BTreeMap};
use std::fmt;
use std::hash::{Hash, Hasher};
use std::ops::Range;

use serde_json::value::RawValue;

use crate::error::ManifestProblem;
use crate::strict::{self, is_whitespace, ParseError, ParseErrorKind};
use crate::{NameProblem, MAX_RECORD_SIZE};

/// The most arrays and objects inside each other that the value of an
/// extension field has. serde_json reads 127 in a record, the object of the
/// record among them, and a contents object is the third of those: the
/// record, its `contents` and the contents object. So a value of 124 fits
/// on every object, and a value that a setter takes can be written on any
/// of them.
pub(crate) const MAX_DEPTH: usize = strict::MAX_NESTING - 3;

/// The name of an extension field, such as `xAmutableQuarry`: `x`, then an
/// ASCII capital letter, then printable ASCII, the characters 32 to 126.
///
/// The specification has the fields a vendor adds named in the style of
/// `x<Vendor>Foobar`, in printable ASCII. So `xVendor_Foo`, `xACME.Field`
/// and `xA b` are names, and `x`, `xfoo`, `x_Foo`, `xCafé` and a name with
/// a control character are not. Every field of the specification starts
/// with a small letter, so no name of a field it has is an extension name.
///
/// ```
/// use uapi16::ExtensionName;
///
/// let name = ExtensionName::new("xAmutableQuarry")?;
/// assert_eq!(name.as_str(), "xAmutableQuarry");
/// assert!(ExtensionName::new("xamutable").is_err());
/// # Ok::<(), uapi16::Error>(())
/// ```
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExtensionName(Box<str>);

impl ExtensionName {
    /// `name` as the name of an extension field. Any other string is
    /// refused. For a string of the form of a name, `x`, an ASCII capital
    /// letter and then ASCII, that contains a control character, the error
    /// says [`NameProblem::ControlCharacter`], as for the name of a file
    /// object.
    pub fn new(name: impl Into<String>) -> Result<ExtensionName, ExtensionNameError> {
        let name = name.into();
        if ExtensionName::is_extension_name(&name) {
            return Ok(ExtensionName(name.into_boxed_str()));
        }
        // A string of the form that is refused contains a control character.
        let form = ExtensionName::has_prefix(&name) && name.is_ascii();
        let problem = form.then_some(NameProblem::ControlCharacter);
        Err(ExtensionNameError { name, problem })
    }

    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The key `key` of an object of a record as the name of an extension
    /// field, if it is one.
    pub(crate) fn from_key(key: &str) -> Option<ExtensionName> {
        ExtensionName::is_extension_name(key).then(|| ExtensionName(key.into()))
    }

    /// Whether `name` is the name of an extension field: a string of the
    /// form, `x`, an ASCII capital letter and then ASCII, without a control
    /// character.
    pub(crate) fn is_extension_name(name: &str) -> bool {
        ExtensionName::has_prefix(name) && strict::is_printable_ascii(name)
    }

    /// Whether `name` begins as the name of an extension field does: with
    /// `x` and an ASCII capital letter.
    fn has_prefix(name: &str) -> bool {
        let bytes = name.as_bytes();
        bytes.first() == Some(&b'x') && bytes.get(1).is_some_and(u8::is_ascii_uppercase)
    }
}

impl fmt::Display for ExtensionName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

impl fmt::Debug for ExtensionName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ExtensionName").field(&self.as_str()).finish()
    }
}

impl AsRef<str> for ExtensionName {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

// A name is ordered and hashed as the string it is, so a map of names finds
// one by a string.
impl Borrow<str> for ExtensionName {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

/// The value of an extension field: one JSON value but null, as text,
/// every token as it was written, without the whitespace between them. A
/// [`Writer`](crate::Writer) writes it with delete and the control
/// characters of C1 in its strings escaped.
///
/// Two values are equal where the specification calls them equivalent.
/// Strings compare once their escapes are decoded, by their code points,
/// and numbers by their exact decimal value, without floating point.
/// Objects compare field by field, in any order, and a field that is null
/// is no field, also in an object inside another one. Arrays compare
/// element by element, in their order. So `1`, `1.0`, `1e0` and `10e-1`
/// are one value, and so are `-0` and `0`, `"\u00e9"` and `"é"`, and
/// `{"a":1,"b":null}` and `{"a":1}`. `9007199254740993` and
/// `9007199254740992` are two, though they are one double, and so are `[]`
/// and `[null]`. Nothing else is interpreted: `"ab"` and `"AB"` are two
/// values, and so are the same bytes in the two alphabets of Base64. The
/// fields this crate knows compare by what they hold instead, so a hash
/// written in either case is one hash, see [`FileObject`].
///
/// The value holds its text and its key, the value in one form, which Eq
/// and Hash work on. So it takes about twice the room of its text. Debug
/// shows both, Display the text.
///
/// ```
/// use uapi16::ExtensionValue;
///
/// let value = ExtensionValue::parse(r#"{ "b": 1.0, "a": "\u00e9" }"#)?;
/// assert_eq!(value.as_str(), r#"{"b":1.0,"a":"\u00e9"}"#);
/// assert_eq!(value, ExtensionValue::parse(r#"{"a":"é","b":1}"#)?);
/// assert_ne!(value, ExtensionValue::parse(r#"{"a":"é","b":2}"#)?);
/// # Ok::<(), uapi16::Error>(())
/// ```
///
/// [`FileObject`]: crate::FileObject
#[derive(Clone)]
pub struct ExtensionValue {
    /// The text, as it was given but for the whitespace between its tokens.
    text: Box<RawValue>,
    /// The value in the one form the comparison works on, see
    /// [`KeyWriter`].
    key: Box<str>,
}

impl ExtensionValue {
    /// The JSON text `text` as the value of an extension field. What a
    /// reader refuses in a record is refused, for the first rule of a
    /// manifest the text breaks, at a byte of the text:
    /// [`ManifestProblem::NotJson`] for what is not one JSON value, a lone
    /// surrogate, a number beyond the range of a double, such as 1e400, and
    /// more than 124 arrays and objects inside each other,
    /// [`ManifestProblem::DuplicateKey`] for an object with a key twice, and
    /// [`ManifestProblem::InvalidString`] for a NUL or a noncharacter in a
    /// string or a key, raw or escaped. Text of more than
    /// [`MAX_RECORD_SIZE`] bytes, which no record holds, is refused before
    /// it is read, with [`ManifestProblem::RecordTooLarge`]. Null is refused
    /// as well, and breaks no rule: a field that is null is not there. The
    /// value keeps every token as it is written, and drops the whitespace
    /// around and between them, which only a string keeps.
    pub fn parse(text: &str) -> Result<ExtensionValue, ExtensionValueError> {
        // Before the compact text and the key are made, which take up to
        // three times as much.
        ExtensionValue::check_size(text.len())?;
        // serde_json reads the text up to what is wrong with it, and the
        // bytes show how deep the text is and where a number is beyond the
        // range of a double, see scan(). What comes first is what the text
        // is refused for.
        let compact = match (strict::read_json(text), compact(text)) {
            (Err(e), Err(fault)) if fault.offset < e.offset => Err(fault),
            (Err(e), _) => Err(e),
            (Ok(()), compact) => compact,
        };
        let compact = compact.map_err(|e| ExtensionValueError(Reason::Rule(e)))?;
        ExtensionValue::from_compact(compact).ok_or(ExtensionValueError(Reason::Null))
    }

    /// Refuses text of `size` bytes where that is more than
    /// [`MAX_RECORD_SIZE`], as a reader refuses a record that is too large
    /// before it reads what it holds.
    pub(crate) fn check_size(size: usize) -> Result<(), ExtensionValueError> {
        if size > MAX_RECORD_SIZE {
            return Err(ExtensionValueError(Reason::TooLarge));
        }
        Ok(())
    }

    /// The value of the JSON text `text`, which a reader takes, see
    /// [`strict::read_json`]: the text without the whitespace between its
    /// tokens, and its key. None for null. A text with more than
    /// [`MAX_DEPTH`] arrays and objects inside each other fails at the one
    /// that is one too many.
    pub(crate) fn from_checked(text: &str) -> Result<Option<ExtensionValue>, ParseError> {
        compact(text).map(ExtensionValue::from_compact)
    }

    /// The value of the JSON text `compact`, which a reader takes and which
    /// has no whitespace between its tokens: the text and its key. None for
    /// null.
    fn from_compact(compact: String) -> Option<ExtensionValue> {
        if compact == "null" {
            return None;
        }
        let key = KeyWriter::key_of(&compact);
        let text = RawValue::from_string(compact).expect("text a reader takes is JSON");
        Some(ExtensionValue { text, key })
    }

    /// The text, every token as it was written, without the whitespace
    /// between them.
    pub fn as_str(&self) -> &str {
        self.text.get()
    }

    /// The text as serde_json writes it: as it is.
    pub(crate) fn raw(&self) -> &RawValue {
        &self.text
    }
}

impl PartialEq for ExtensionValue {
    fn eq(&self, other: &ExtensionValue) -> bool {
        self.key == other.key
    }
}

impl Eq for ExtensionValue {}

impl Hash for ExtensionValue {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.key.hash(state);
    }
}

impl fmt::Debug for ExtensionValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExtensionValue")
            .field("text", &self.as_str())
            .field("key", &&*self.key)
            .finish()
    }
}

impl fmt::Display for ExtensionValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A string that is not the name of an extension field, the error of
/// [`ExtensionName::new`]. It says why, and hands the string back.
///
/// ```
/// use uapi16::{ExtensionName, NameProblem};
///
/// let e = ExtensionName::new("xA\u{1}").unwrap_err();
/// assert_eq!(e.name_problem(), Some(NameProblem::ControlCharacter));
/// assert_eq!(
///     e.to_string(),
///     "'xA\\u{1}' is not an extension name: name contains a control character"
/// );
/// assert_eq!(ExtensionName::new("xa").unwrap_err().name_problem(), None);
/// assert_eq!(ExtensionName::new("xCafé").unwrap_err().name_problem(), None);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtensionNameError {
    /// The string that is not an extension name.
    name: String,
    /// The rule of a name it breaks, where it breaks one.
    problem: Option<NameProblem>,
}

impl ExtensionNameError {
    /// The rule of a name the string breaks, as the name of a file object
    /// would: [`NameProblem::ControlCharacter`] for a string of the form of
    /// a name, `x`, an ASCII capital letter and then ASCII, that contains a
    /// control character. None for any other string, such as one that is
    /// not ASCII.
    pub fn name_problem(&self) -> Option<NameProblem> {
        self.problem
    }

    /// The string that is not an extension name.
    pub fn as_str(&self) -> &str {
        &self.name
    }

    /// The string that is not an extension name, handed back without a
    /// copy.
    pub fn into_string(self) -> String {
        self.name
    }
}

impl fmt::Display for ExtensionNameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "'{}' is not an extension name", self.name.escape_debug())?;
        match self.problem {
            Some(problem) => write!(f, ": {}", problem),
            None => Ok(()),
        }
    }
}

impl std::error::Error for ExtensionNameError {}

/// Why JSON text is no value of an extension field, the error of
/// [`ExtensionValue::parse`]: the first rule of a manifest the text breaks
/// and the byte where it does, as a reader says them of a record with the
/// text, or null, which breaks none. For text that is not valid JSON, the
/// reader can name another byte, or the fault in other words, though the
/// rule is [`ManifestProblem::NotJson`] either way.
///
/// It converts into an [`Error`] of the kind
/// [`ErrorKind::InvalidArgument`], so `?` takes it in a function that
/// returns one.
///
/// ```
/// use uapi16::{ExtensionValue, ManifestProblem};
///
/// let e = ExtensionValue::parse(r#"{"a":1,"a":2}"#).unwrap_err();
/// assert_eq!(e.manifest_problem(), Some(ManifestProblem::DuplicateKey));
/// assert_eq!(e.offset(), Some(10));
/// assert_eq!(
///     e.to_string(),
///     "the value has a key twice in an object: duplicate key at byte 10"
/// );
/// ```
///
/// [`Error`]: crate::Error
/// [`ErrorKind::InvalidArgument`]: crate::ErrorKind::InvalidArgument
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtensionValueError(Reason);

/// Why an [`ExtensionValueError`] refuses the text.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Reason {
    /// It breaks a rule of a manifest, at the byte the error names.
    Rule(ParseError),
    /// It has more than [`MAX_RECORD_SIZE`] bytes.
    TooLarge,
    /// It is null, which breaks no rule.
    Null,
}

impl ExtensionValueError {
    /// The rule of a manifest the text breaks:
    /// [`ManifestProblem::NotJson`], [`ManifestProblem::DuplicateKey`],
    /// [`ManifestProblem::InvalidString`] or
    /// [`ManifestProblem::RecordTooLarge`], see [`ExtensionValue::parse`].
    /// None for null.
    pub fn manifest_problem(&self) -> Option<ManifestProblem> {
        match &self.0 {
            Reason::Rule(error) => Some(match error.kind {
                ParseErrorKind::Syntax => ManifestProblem::NotJson,
                ParseErrorKind::DuplicateKey => ManifestProblem::DuplicateKey,
                ParseErrorKind::StringRule => ManifestProblem::InvalidString,
            }),
            Reason::TooLarge => Some(ManifestProblem::RecordTooLarge),
            Reason::Null => None,
        }
    }

    /// The byte of the text where it breaks the rule, counting from 0, which
    /// is [`MAX_RECORD_SIZE`] for text that is too large. None for null.
    pub fn offset(&self) -> Option<usize> {
        match &self.0 {
            Reason::Rule(error) => Some(error.offset),
            Reason::TooLarge => Some(MAX_RECORD_SIZE),
            Reason::Null => None,
        }
    }
}

impl fmt::Display for ExtensionValueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // What a reader says of a record, said of the value.
        let error = match &self.0 {
            Reason::Rule(error) => error,
            Reason::TooLarge => return write!(f, "the value exceeds {} bytes", MAX_RECORD_SIZE),
            Reason::Null => return f.write_str("the value is null, which no extension field has"),
        };
        match error.kind {
            ParseErrorKind::Syntax => write!(f, "the value is not valid JSON: {}", error),
            ParseErrorKind::DuplicateKey => write!(f, "the value has a key twice in an object: {}", error),
            ParseErrorKind::StringRule => write!(f, "the value has an invalid string: {}", error),
        }
    }
}

impl std::error::Error for ExtensionValueError {}

/// The extension fields of an object, by their names. An object has the
/// extension fields it has, maybe none: unlike its extended attributes,
/// they have no state that says nothing about them.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct Extensions(BTreeMap<ExtensionName, ExtensionValue>);

impl Extensions {
    /// Whether there are none.
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The fields, in the order of their names.
    pub(crate) fn iter(&self) -> btree_map::Iter<'_, ExtensionName, ExtensionValue> {
        self.0.iter()
    }

    /// The value of the field `name`, if there is one.
    pub(crate) fn get(&self, name: &str) -> Option<&ExtensionValue> {
        self.0.get(name)
    }

    /// Makes `extensions` the fields, in place of those there were.
    pub(crate) fn set(&mut self, extensions: BTreeMap<ExtensionName, ExtensionValue>) {
        self.0 = extensions;
    }

    /// Adds the field `name` with the value `value`, or gives the field of
    /// that name that value, and returns the value it had.
    pub(crate) fn add(&mut self, name: ExtensionName, value: ExtensionValue) -> Option<ExtensionValue> {
        self.0.insert(name, value)
    }
}

impl From<BTreeMap<ExtensionName, ExtensionValue>> for Extensions {
    fn from(extensions: BTreeMap<ExtensionName, ExtensionValue>) -> Extensions {
        Extensions(extensions)
    }
}

/// The JSON text `text` without the whitespace between its tokens.
/// Whitespace inside a string stays. Fails for what [`scan`] finds wrong
/// with the text, with room for [`MAX_DEPTH`] arrays and objects inside
/// each other.
fn compact(text: &str) -> Result<String, ParseError> {
    let mut compact = String::with_capacity(text.len());
    // Where the bytes start that go into the compact text as they are.
    let mut kept = 0;
    scan(text, MAX_DEPTH, |at| {
        // Whitespace is ASCII, so the text is cut at characters.
        compact.push_str(&text[kept..at]);
        kept = at + 1;
    })?;
    compact.push_str(&text[kept..]);
    Ok(compact)
}

/// What [`scan`] finds wrong with the JSON text `text`, with room for
/// `limit` arrays and objects inside each other, or None.
pub(crate) fn fault(text: &str, limit: usize) -> Option<ParseError> {
    scan(text, limit, |_| {}).err()
}

/// Goes through the bytes of the JSON text `text`, and hands `whitespace`
/// where each byte of whitespace outside its strings is. Fails at the first
/// of two faults, as serde_json says them of a record: more than `limit`
/// arrays and objects inside each other, at the one that is one too many,
/// and a number beyond the range of a double, see [`number`]. Both are
/// found in the bytes, whatever serde_json hands a visitor for a number:
/// with arbitrary_precision that is an object, and serde_json checks no
/// range.
fn scan(text: &str, limit: usize, mut whitespace: impl FnMut(usize)) -> Result<(), ParseError> {
    let bytes = text.as_bytes();
    let (mut at, mut depth, mut in_string, mut escaped) = (0, 0_usize, false, false);
    while let Some(&byte) = bytes.get(at) {
        if in_string {
            match byte {
                _ if escaped => escaped = false,
                b'\\' => escaped = true,
                b'"' => in_string = false,
                _ => {}
            }
        } else {
            match byte {
                b'"' => in_string = true,
                b'[' | b'{' => {
                    depth += 1;
                    if depth > limit {
                        return Err(syntax_error(at, strict::RECURSION_LIMIT));
                    }
                }
                // Text that is no JSON can close more than it opens.
                b']' | b'}' => depth = depth.saturating_sub(1),
                b'-' | b'0'..=b'9' => {
                    at = number(text, at)?;
                    continue;
                }
                byte if is_whitespace(byte) => whitespace(at),
                _ => {}
            }
        }
        at += 1;
    }
    Ok(())
}

/// Reads the number of the JSON text `text` that starts at the byte
/// `start`, and returns where it ends. Fails where Rust reads a number
/// beyond the range of a double, at the byte where serde_json gives up on
/// it: its last byte, or for a number that is not 0 the digit that takes a
/// positive exponent beyond what an i32 holds, which serde_json counts it
/// in. What is no number, such as `01` or `1.`, is serde_json's to refuse,
/// and ends where it stops being one.
fn number(text: &str, start: usize) -> Result<usize, ParseError> {
    let bytes = text.as_bytes();
    let digits = |from: usize| from + bytes[from..].iter().take_while(|byte| byte.is_ascii_digit()).count();
    let first = start + usize::from(bytes[start] == b'-');
    let mut at = match bytes.get(first) {
        // One leading 0 at most.
        Some(b'0') => first + 1,
        Some(b'1'..=b'9') => digits(first + 1),
        _ => return Ok(first),
    };
    if bytes.get(at) == Some(&b'.') {
        let fraction = digits(at + 1);
        if fraction == at + 1 {
            return Ok(fraction);
        }
        at = fraction;
    }
    let not_zero = bytes[first..at].iter().any(|byte| matches!(byte, b'1'..=b'9'));
    if let Some(b'e' | b'E') = bytes.get(at) {
        let sign = bytes.get(at + 1).copied().filter(|&byte| byte == b'+' || byte == b'-');
        let from = at + 1 + usize::from(sign.is_some());
        let end = digits(from);
        if end == from {
            return Ok(end);
        }
        if not_zero && sign != Some(b'-') {
            let mut exponent = 0i32;
            for (at, &digit) in (from..end).zip(&bytes[from..end]) {
                let next = exponent
                    .checked_mul(10)
                    .and_then(|e| e.checked_add(i32::from(digit - b'0')));
                exponent = next.ok_or_else(|| syntax_error(at, strict::NUMBER_OUT_OF_RANGE))?;
            }
        }
        at = end;
    }
    match text[start..at].parse::<f64>() {
        Ok(number) if number.is_infinite() => Err(syntax_error(at - 1, strict::NUMBER_OUT_OF_RANGE)),
        _ => Ok(at),
    }
}

/// The syntax error `message` at the byte `at`, as serde_json says it.
fn syntax_error(at: usize, message: &'static str) -> ParseError {
    ParseError {
        offset: at,
        message: message.into(),
        kind: ParseErrorKind::Syntax,
    }
}

/// Writes the key of a value of an extension field: the value in the one
/// form that the equivalence of the specification has of it, as JSON text.
/// Two values are equivalent where their keys are the same bytes. The key
/// has no whitespace. Strings have their escapes decoded and are written
/// with only the escapes JSON needs. A number is its sign, its first
/// significant digit, the other significant digits after a point and the
/// exponent of the first one: `1.5e0`, `-9e-3`, and zero is `0`. The
/// fields of an object are in the order of their names, without those that
/// are null. The text is one that a reader takes and that has no whitespace
/// between its tokens, see [`compact`].
///
/// Each object is written as its fields come, and then put in order where
/// they are not. That moves what the object holds once, so a byte moves at
/// most once for every object it is in.
struct KeyWriter<'t> {
    text: &'t str,
    /// Where the next token starts.
    at: usize,
    key: String,
    /// The names of the fields of the objects the writer is in, decoded,
    /// one behind the other.
    names: String,
    /// The fields of those objects that are written so far: where the name
    /// is in `names`, and where the field is in `key`.
    fields: Vec<(Range<usize>, Range<usize>)>,
    /// A string while it is decoded.
    string: String,
    /// The fields of an object, while they are put in order.
    sorted: String,
    /// The digits of a number, before and after its point.
    digits: Vec<u8>,
}

impl<'t> KeyWriter<'t> {
    /// The key of the compact JSON text `text`, see [`KeyWriter`].
    fn key_of(text: &'t str) -> Box<str> {
        let mut writer = KeyWriter {
            text,
            at: 0,
            key: String::with_capacity(text.len()),
            names: String::new(),
            fields: Vec::new(),
            string: String::new(),
            sorted: String::new(),
            digits: Vec::new(),
        };
        writer.value();
        writer.key.into_boxed_str()
    }

    /// The next byte of the text, which is there: the text is JSON.
    fn peek(&self) -> u8 {
        self.text.as_bytes()[self.at]
    }

    /// Writes the value the text has at `at`.
    fn value(&mut self) {
        match self.peek() {
            b'{' => self.object(),
            b'[' => {
                self.key.push('[');
                self.at += 1;
                let mut first = true;
                while self.peek() != b']' {
                    if !first {
                        self.key.push(',');
                        // The comma of the text.
                        self.at += 1;
                    }
                    first = false;
                    self.value();
                }
                self.key.push(']');
                self.at += 1;
            }
            b'"' => {
                let mut string = std::mem::take(&mut self.string);
                string.clear();
                self.decode_string(&mut string);
                write_string(&mut self.key, &string);
                self.string = string;
            }
            b't' => self.literal("true"),
            b'f' => self.literal("false"),
            b'n' => self.literal("null"),
            _ => self.number(),
        }
    }

    /// Writes the literal `literal`, which the text has at `at`.
    fn literal(&mut self, literal: &str) {
        self.key.push_str(literal);
        self.at += literal.len();
    }

    /// Writes the object the text has at `at`: its fields that are not
    /// null, in the order of their names.
    fn object(&mut self) {
        let start = self.key.len();
        let (names, fields) = (self.names.len(), self.fields.len());
        self.key.push('{');
        self.at += 1;
        while self.peek() != b'}' {
            if self.peek() == b',' {
                self.at += 1;
            }
            let name_start = self.names.len();
            let mut decoded = std::mem::take(&mut self.names);
            self.decode_string(&mut decoded);
            self.names = decoded;
            let name = name_start..self.names.len();
            // The colon.
            self.at += 1;
            if self.text[self.at..].starts_with("null") {
                self.at += "null".len();
                self.names.truncate(name_start);
                continue;
            }
            if self.fields.len() > fields {
                self.key.push(',');
            }
            let field_start = self.key.len();
            write_string(&mut self.key, &self.names[name.clone()]);
            self.key.push(':');
            self.value();
            self.fields.push((name, field_start..self.key.len()));
        }
        self.at += 1;
        let ordered = self.fields[fields..]
            .windows(2)
            .all(|pair| self.names[pair[0].0.clone()] < self.names[pair[1].0.clone()]);
        if !ordered {
            let names = &self.names;
            self.fields[fields..].sort_unstable_by(|one, other| names[one.0.clone()].cmp(&names[other.0.clone()]));
            self.sorted.clear();
            for (index, (_, field)) in self.fields[fields..].iter().enumerate() {
                if index > 0 {
                    self.sorted.push(',');
                }
                self.sorted.push_str(&self.key[field.clone()]);
            }
            self.key.truncate(start + 1);
            self.key.push_str(&self.sorted);
        }
        self.key.push('}');
        self.names.truncate(names);
        self.fields.truncate(fields);
    }

    /// Decodes the string the text has at `at` into `into`.
    fn decode_string(&mut self, into: &mut String) {
        self.at += 1;
        let mut kept = self.at;
        loop {
            match self.peek() {
                b'"' => {
                    into.push_str(&self.text[kept..self.at]);
                    self.at += 1;
                    return;
                }
                b'\\' => {
                    into.push_str(&self.text[kept..self.at]);
                    let escape = self.text.as_bytes()[self.at + 1];
                    self.at += 2;
                    let decoded = match escape {
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => self.decode_unicode_escape(),
                        // '"', '\\' and '/' stand for themselves.
                        escape => char::from(escape),
                    };
                    into.push(decoded);
                    kept = self.at;
                }
                _ => self.at += 1,
            }
        }
    }

    /// The character of the `\u` escape whose hex digits the text has at
    /// `at`, and of the low surrogate behind it, where it is a high one.
    /// A reader takes no lone surrogate.
    fn decode_unicode_escape(&mut self) -> char {
        let unit = self.hex_digits();
        if let Some(Ok(c)) = char::decode_utf16([unit]).next() {
            return c;
        }
        // The backslash and the u of the low surrogate.
        self.at += 2;
        let low = self.hex_digits();
        char::decode_utf16([unit, low])
            .next()
            .and_then(Result::ok)
            .expect("a reader takes no lone surrogate")
    }

    /// The four hex digits the text has at `at`, as a number.
    fn hex_digits(&mut self) -> u16 {
        let digits = &self.text[self.at..self.at + 4];
        self.at += 4;
        u16::from_str_radix(digits, 16).expect("a reader takes no escape without its four hex digits")
    }

    /// Writes the number the text has at `at`, see [`KeyWriter`].
    fn number(&mut self) {
        let negative = self.peek() == b'-';
        if negative {
            self.at += 1;
        }
        let integer = self.digits();
        let fraction = if self.text[self.at..].starts_with('.') {
            self.at += 1;
            self.digits()
        } else {
            ""
        };
        let mut exponent = (false, "");
        if self.text[self.at..].starts_with(['e', 'E']) {
            self.at += 1;
            let sign = self.text[self.at..].starts_with(['+', '-']);
            if sign {
                self.at += 1;
            }
            exponent = (sign && self.text.as_bytes()[self.at - 1] == b'-', self.digits());
        }
        self.digits.clear();
        self.digits.extend(integer.bytes().chain(fraction.bytes()));
        let Some(first) = self.digits.iter().position(|&digit| digit != b'0') else {
            // Zero has no sign.
            self.key.push('0');
            return;
        };
        let last = self.digits.iter().rposition(|&digit| digit != b'0').unwrap_or(first);
        if negative {
            self.key.push('-');
        }
        let significant = &self.digits[first..=last];
        self.key.push(char::from(significant[0]));
        if significant.len() > 1 {
            self.key.push('.');
            self.key.extend(significant[1..].iter().map(|&digit| char::from(digit)));
        }
        // The exponent of the first significant digit: that of the last
        // digit of the integer is the one the text gives.
        let shift = integer.len() as i128 - 1 - first as i128;
        self.key.push('e');
        push_exponent(&mut self.key, exponent.0, exponent.1, shift);
    }

    /// The digits the text has at `at`.
    fn digits(&mut self) -> &'t str {
        let start = self.at;
        let length = self.text.as_bytes()[start..]
            .iter()
            .position(|byte| !byte.is_ascii_digit())
            .unwrap_or(self.text.len() - start);
        self.at += length;
        &self.text[start..self.at]
    }
}

/// Writes `string` into `key` as a JSON string with only the escapes JSON
/// needs: a quote, a backslash and the control characters.
fn write_string(key: &mut String, string: &str) {
    key.push('"');
    for c in string.chars() {
        match c {
            '"' => key.push_str("\\\""),
            '\\' => key.push_str("\\\\"),
            '\u{8}' => key.push_str("\\b"),
            '\u{c}' => key.push_str("\\f"),
            '\n' => key.push_str("\\n"),
            '\r' => key.push_str("\\r"),
            '\t' => key.push_str("\\t"),
            c if u32::from(c) < 0x20 => {
                let code = u32::from(c);
                key.push_str("\\u00");
                key.push(char::from(b"0123456789abcdef"[(code >> 4) as usize]));
                key.push(char::from(b"0123456789abcdef"[(code & 0xf) as usize]));
            }
            c => key.push(c),
        }
    }
    key.push('"');
}

/// Writes the exponent `digits`, which is negative where `negative` says so,
/// with `shift` added to it, into `key`. The text can give an exponent of
/// any length, so one that no i128 holds is added to digit by digit. The
/// shift is never longer than the text.
fn push_exponent(key: &mut String, negative: bool, digits: &str, shift: i128) {
    let digits = digits.trim_start_matches('0');
    // An i128 holds every number of 37 digits, and the shift is far smaller.
    if digits.len() < 38 {
        let exponent: i128 = if digits.is_empty() {
            0
        } else {
            digits.parse().expect("digits")
        };
        let exponent = if negative { -exponent } else { exponent };
        key.push_str(&(exponent + shift).to_string());
        return;
    }
    // The exponent is larger than the shift, so the sum has its sign.
    if negative {
        key.push('-');
    }
    let adds = negative == (shift < 0);
    key.push_str(&add_decimal(digits, shift.unsigned_abs(), adds));
}

/// The decimal number `digits` plus `other`, or minus it where `adds` is
/// false, which leaves a number that is not negative.
fn add_decimal(digits: &str, other: u128, adds: bool) -> String {
    let mut result: Vec<u8> = digits.bytes().rev().map(|digit| digit - b'0').collect();
    let mut carry = other;
    for digit in result.iter_mut() {
        if carry == 0 {
            break;
        }
        let place = (carry % 10) as u8;
        carry /= 10;
        if adds {
            let sum = *digit + place;
            *digit = sum % 10;
            carry += u128::from(sum / 10);
        } else if *digit >= place {
            *digit -= place;
        } else {
            *digit = *digit + 10 - place;
            carry += 1;
        }
    }
    if carry > 0 {
        // Only an addition carries past the last digit.
        result.extend(carry.to_string().bytes().rev().map(|digit| digit - b'0'));
    }
    while result.len() > 1 && result.last() == Some(&0) {
        result.pop();
    }
    result.iter().rev().map(|&digit| char::from(b'0' + digit)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{equivalent_values, MAX_NESTING};
    use std::collections::HashSet;
    use std::fmt::Write as _;

    fn value(text: &str) -> ExtensionValue {
        ExtensionValue::parse(text).unwrap_or_else(|e| panic!("{:?}: {}", text, e))
    }

    /// The key of the value of `text`.
    fn key(text: &str) -> String {
        value(text).key.into()
    }

    /// Whether the values of `one` and `other` are equal, which their
    /// hashes agree with.
    fn equal(one: &str, other: &str) -> bool {
        let (one, other) = (value(one), value(other));
        let equal = one == other;
        let set: HashSet<ExtensionValue> = [one, other].into();
        assert_eq!(set.len() == 1, equal);
        equal
    }

    #[test]
    fn names() {
        for name in [
            "xA",
            "xAmutableQuarry",
            "xVendor_Foo",
            "xVendor-Foo",
            "xACME.Field",
            "xA b",
            "xA ",
            "xA~",
        ] {
            let taken = ExtensionName::new(name).unwrap();
            assert_eq!(taken.as_str(), name);
            assert_eq!(taken.to_string(), name);
            let borrowed: &str = taken.borrow();
            assert_eq!(borrowed, name);
        }
        // Any other string is none: one that doesn't start with x and a
        // capital letter, and one with a character after them that is not
        // printable ASCII, such as NUL, another control character or one
        // beyond ASCII. A string of the form, x, a capital letter and then
        // ASCII, that contains a control character breaks the rule of a name
        // that the name of a file object would break, and any other string
        // none.
        let control = Some(NameProblem::ControlCharacter);
        for (name, problem) in [
            ("", None),
            ("x", None),
            ("xa", None),
            ("x_A", None),
            ("x1", None),
            ("X", None),
            ("XA", None),
            ("yA", None),
            ("\u{e9}A", None),
            ("xa\u{e9}", None),
            ("xa\u{ffff}", None),
            ("xA\u{e9}t\u{e9}", None),
            ("xZ\u{1f600}", None),
            ("xA\u{80}", None),
            ("xA\u{ffff}", None),
            ("xA\u{fdd0}", None),
            ("xA\0\u{ffff}", None),
            ("xA\u{1}\u{e9}", None),
            ("xa\u{1}", None),
            ("xA\0", control),
            ("xAb\0c", control),
            ("xA\u{1}", control),
            ("xA\u{1f}", control),
            ("xA\t", control),
            ("xA\u{7f}", control),
        ] {
            let e = ExtensionName::new(name).unwrap_err();
            assert_eq!((e.as_str(), e.name_problem()), (name, problem));
            let message = format!("'{}' is not an extension name", name.escape_debug());
            let message = match problem {
                Some(problem) => format!("{}: {}", message, problem),
                None => message,
            };
            assert_eq!(e.to_string(), message);
            assert_eq!(e.clone().into_string(), name);
            // It converts into an error of the crate, which has the problem.
            let e = crate::Error::from(e);
            assert_eq!(
                (e.kind(), e.name_problem()),
                (crate::ErrorKind::InvalidArgument, problem)
            );
            assert_eq!(e.to_string(), message);
        }
        // In the order of their bytes.
        let mut names: Vec<ExtensionName> = ["xZ", "xAb", "xA", "xB~", "xB ", "xB_"]
            .into_iter()
            .map(|name| ExtensionName::new(name).unwrap())
            .collect();
        names.sort();
        let names: Vec<&str> = names.iter().map(ExtensionName::as_str).collect();
        assert_eq!(names, ["xA", "xAb", "xB ", "xB_", "xB~", "xZ"]);
        assert_eq!(
            format!("{:?}", ExtensionName::new("xA").unwrap()),
            r#"ExtensionName("xA")"#
        );
    }

    /// A value keeps every token as it was written. It drops the whitespace
    /// around and between the tokens, and keeps what a string has.
    #[test]
    fn values_keep_their_tokens() {
        let tiny = format!("0.{}1", "0".repeat(400));
        let long = "9".repeat(300);
        for text in [
            "0",
            "-1.5e3",
            "1E+2",
            r#""s""#,
            "true",
            "false",
            "[]",
            "{}",
            "[null]",
            r#"{"a":null}"#,
            r#"{"b":1,"a":[1,{"c":null}]}"#,
            r#""\u00e9\/\n\"\\""#,
            "\"\u{e9}\u{2028}\"",
            "1e300",
            "-1e300",
            "1.7976931348623158e308",
            "1e-400",
            "1e-99999999999999999999",
            &long,
            &tiny,
        ] {
            assert_eq!(value(text).as_str(), text);
            assert_eq!(value(text).to_string(), text);
        }
        for (text, compact) in [
            (" 1 ", "1"),
            ("\t[ 1 ,\n2 ]\r\n", "[1,2]"),
            (r#"{ "a b" : [ "c d" , { } ] }"#, r#"{"a b":["c d",{}]}"#),
            // A quote and a backslash in front of the quote that ends a
            // string.
            (r#"[ "\"" , "a\\" , "\\\"" ]"#, r#"["\"","a\\","\\\""]"#),
            (r#"{ "\\" : "\" " }"#, r#"{"\\":"\" "}"#),
        ] {
            assert_eq!(value(text).as_str(), compact, "{:?}", text);
        }
    }

    /// What a reader refuses is no value, for the first rule of a manifest
    /// the text breaks, at its byte. Text that no record holds is refused
    /// before it is read, whatever it is. Null is no value either, and
    /// breaks no rule.
    #[test]
    fn refused_values() {
        let deep = |depth: usize| format!("{}1{}", "[".repeat(depth), "]".repeat(depth));
        let long = "9".repeat(400);
        let (too_deep, nested, deepest) = (deep(MAX_DEPTH + 1), deep(MAX_NESTING), deep(10_000));
        // A string one byte too large, a value that whitespace makes too
        // large, and text that is no JSON from its first byte.
        let quoted = |size: usize| format!("\"{}\"", "a".repeat(size - 2));
        let (large, spaced, broken) = (
            quoted(MAX_RECORD_SIZE + 1),
            format!("{}1", " ".repeat(MAX_RECORD_SIZE)),
            format!("x{}", " ".repeat(MAX_RECORD_SIZE)),
        );
        let (json, twice, string, record) = (
            ManifestProblem::NotJson,
            ManifestProblem::DuplicateKey,
            ManifestProblem::InvalidString,
            ManifestProblem::RecordTooLarge,
        );
        for (text, problem, at) in [
            ("", json, 0),
            (" ", json, 1),
            ("1 2", json, 2),
            ("[1,]", json, 3),
            ("{", json, 1),
            ("01", json, 1),
            ("1.", json, 2),
            (".5", json, 0),
            ("+1", json, 0),
            ("nul", json, 3),
            ("'a'", json, 0),
            ("[1]x", json, 3),
            (r#"{"a":1,"a":2}"#, twice, 10),
            (r#"{"a":1,"\u0061":2}"#, twice, 15),
            (r#"[{"a":{"b":1,"b":1}}]"#, twice, 16),
            (r#""\u0000""#, string, 8),
            (r#"{"\u0000":1}"#, string, 9),
            ("\"\u{ffff}\"", string, 5),
            (r#""\uffff""#, string, 8),
            (r#""\ufdd0""#, string, 8),
            (r#"{"\uffff":1}"#, string, 9),
            (r#""\ud800""#, json, 7),
            (r#""\udc00""#, json, 6),
            (r#""\ud800\u0041""#, json, 12),
            ("1e400", json, 4),
            ("-1e400", json, 5),
            ("[1e400,]", json, 5),
            ("1e99999999999999999999", json, 11),
            (&long, json, 399),
            (&too_deep, json, MAX_DEPTH),
            (&nested, json, MAX_DEPTH),
            (&deepest, json, MAX_DEPTH),
            (&large, record, MAX_RECORD_SIZE),
            (&spaced, record, MAX_RECORD_SIZE),
            (&broken, record, MAX_RECORD_SIZE),
        ] {
            let e = ExtensionValue::parse(text).unwrap_err();
            assert_eq!(
                (e.manifest_problem(), e.offset()),
                (Some(problem), Some(at)),
                "{:?}: {}",
                text,
                e
            );
        }
        // MAX_RECORD_SIZE bytes are taken, and a writer refuses the record
        // they would make.
        assert_eq!(value(&quoted(MAX_RECORD_SIZE)).as_str().len(), MAX_RECORD_SIZE);
        for text in ["null", " null "] {
            let e = ExtensionValue::parse(text).unwrap_err();
            assert_eq!((e.manifest_problem(), e.offset()), (None, None));
            assert_eq!(e.to_string(), "the value is null, which no extension field has");
        }
        // What a reader says of a record, said of the value.
        for (text, message) in [
            ("[1,]", "the value is not valid JSON: trailing comma at byte 3"),
            (
                r#"{"a":1,"a":2}"#,
                "the value has a key twice in an object: duplicate key at byte 10",
            ),
            (
                "\"\u{fdd0}\"",
                "the value has an invalid string: noncharacter in string at byte 5",
            ),
            ("[1e400]", "the value is not valid JSON: number out of range at byte 5"),
            (
                &too_deep,
                "the value is not valid JSON: recursion limit exceeded at byte 124",
            ),
            (&large, "the value exceeds 4194304 bytes"),
        ] {
            assert_eq!(ExtensionValue::parse(text).unwrap_err().to_string(), message);
        }
        let e = crate::Error::from(ExtensionValue::parse("[1,]").unwrap_err());
        assert_eq!(e.kind(), crate::ErrorKind::InvalidArgument);
        assert_eq!(e.to_string(), "the value is not valid JSON: trailing comma at byte 3");
    }

    /// A value has at most 124 arrays and objects inside each other,
    /// whichever they are.
    #[test]
    fn depth() {
        assert_eq!(MAX_DEPTH, MAX_NESTING - 3);
        let mixed = |depth: usize| {
            let open: String = (0..depth)
                .map(|at| if at % 2 == 0 { "[" } else { r#"{"a":"# })
                .collect();
            let close: String = (0..depth).rev().map(|at| if at % 2 == 0 { "]" } else { "}" }).collect();
            format!("{}1{}", open, close)
        };
        for depth in [1, 2, MAX_DEPTH - 1, MAX_DEPTH] {
            for text in [
                format!("{}{}", "[".repeat(depth), "]".repeat(depth)),
                format!("{}1{}", r#"{"a":"#.repeat(depth), "}".repeat(depth)),
                mixed(depth),
            ] {
                assert_eq!(value(&text).as_str(), text);
                assert_eq!(ExtensionValue::parse(&format!("[{}]", text)).is_ok(), depth < MAX_DEPTH);
            }
        }
        // Brackets in strings are no arrays and objects. The one too many
        // is the first bracket that goes past the limit.
        let prefix = r#"["[{\"]","#;
        let deep = format!("{}{}{}", prefix, "[".repeat(MAX_DEPTH - 2), "]".repeat(MAX_DEPTH - 1));
        assert_eq!(value(&deep).as_str(), deep);
        let deeper = format!("{} {}{}", prefix, "[".repeat(MAX_DEPTH), "]".repeat(MAX_DEPTH + 1));
        let first = prefix.len() + " ".len() + MAX_DEPTH - 1;
        let e = ExtensionValue::from_checked(&deeper).unwrap_err();
        assert_eq!((e.offset, e.message.as_ref()), (first, strict::RECURSION_LIMIT));
        assert_eq!(ExtensionValue::from_checked(" null\n"), Ok(None));
    }

    /// Arrays and objects inside each other are counted in the bytes of a
    /// text. A bracket in a string is none, whatever quotes and backslashes
    /// come in front of it, and a number is none, whatever is around it.
    /// Arrays and objects that end make room again. The one too many is
    /// where its bracket is, as serde_json says of a record.
    #[test]
    fn depth_in_the_bytes() {
        // Where the first array or object too many starts.
        let too_deep = |text: &str, room: usize| {
            fault(text, room).map(|e| {
                assert_eq!(
                    (e.message.as_ref(), e.kind),
                    (strict::RECURSION_LIMIT, ParseErrorKind::Syntax)
                );
                e.offset
            })
        };
        // What is in front of the bracket that is one too many where there
        // is room for 2, and that bracket with what follows it.
        for (front, behind) in [
            ("[[", "[1]]]"),
            (r#"{"a":{"b":"#, r#"{"c":1}}}"#),
            ("[[1],[2],[", "[3]]]"),
            (r#"["[[{", {"a": "]]", "b":"#, "[1]}]"),
            (r#"["\"[", {"a\"{":"#, "[1]}]"),
            (r#"["a\\", {"b\\\\":"#, "[1]}]"),
            (r#"["\\\"[", {"c":"#, "[1]}]"),
            (" [\n\t{ \"a\" :\r\n ", "[ 1 ] } ] "),
        ] {
            let text = format!("{}{}", front, behind);
            assert_eq!(strict::read_json(&text), Ok(()), "{}", text);
            assert_eq!(too_deep(&text, 2), Some(front.len()), "{}", text);
            assert_eq!(fault(&text, 3), None, "{}", text);
        }
        assert_eq!(fault("[[1.5,-0.0e-1,123]]", 2), None);
        // serde_json stops at the same bracket in a record that has no room
        // for more around the text.
        for (open, close) in [("[", "]"), (r#"{"k":"#, "}")] {
            let nested = |n: usize| format!("{}1{}", open.repeat(n), close.repeat(n));
            for room in [0, 10, MAX_NESTING - 1] {
                assert_eq!(fault(&nested(room), room), None);
                let at = too_deep(&nested(room + 1), room).unwrap();
                assert_eq!(at, room * open.len());
                let above = MAX_NESTING - room;
                let record = format!("{}{}{}", open.repeat(above), nested(room + 1), close.repeat(above));
                let e = strict::read_json(&record).unwrap_err();
                assert_eq!(
                    (e.offset, e.message.as_ref()),
                    (above * open.len() + at, strict::RECURSION_LIMIT)
                );
            }
        }
    }

    /// A number beyond the range of a double is found in the bytes, where
    /// serde_json gives up on it: at its last byte, or for a number that is
    /// not 0 at the digit that takes a positive exponent beyond an i32.
    /// Rust reads the number, and rounds it as serde_json does. serde_json
    /// says the same of the text, unless it has arbitrary_precision, which
    /// takes any number.
    #[test]
    fn range_in_the_bytes() {
        let arbitrary_precision = serde_json::from_str::<serde_json::Value>("1e400").is_ok();
        // The largest integer that rounds to the largest double, and the
        // one above it, which is as far from it as from 2^1024 and rounds
        // to the even one of them, beyond the range.
        let below = "179769313486231580793728971405303415079934132710037826936173778980444968292764750946649017977587207096330286416692887910946555547851940402630657488671505820681908902000708383676273854845817711531764475730270069855571366959622842914819860834936475292719074168444365510704342711559699508093042880177904174497791";
        let tie = format!("{}2", &below[..below.len() - 1]);
        let (nines, fewer) = ("9".repeat(309), "9".repeat(308));
        let last = |text: &str| Some(text.len() - 1);
        for (number, at) in [
            ("1.7976931348623157e308", None),
            ("1.7976931348623158e308", None),
            ("1.7976931348623159e308", last("1.7976931348623159e308")),
            ("-1.7976931348623159e308", last("-1.7976931348623159e308")),
            (below, None),
            (&tie, last(&tie)),
            (&fewer, None),
            (&nines, last(&nines)),
            ("1e308", None),
            ("1e309", Some(4)),
            ("1E+0000000000000000000309", last("1E+0000000000000000000309")),
            ("0.1e310", Some(6)),
            ("1e2147483647", Some(11)),
            ("1e2147483648", Some(11)),
            ("1e99999999999999999999", Some(11)),
            ("1.5e99999999999999999999", Some(13)),
            ("0.0000000001e2147483647", Some(22)),
            ("0e99999999999999999999", None),
            ("-0.0e99999999999999999999", None),
            ("1e-99999999999999999999", None),
            ("4.9e-324", None),
            ("1e-400", None),
        ] {
            for (front, behind) in [("", ""), ("[1,{\"a\": ", "}]"), (" ", " ")] {
                let text = format!("{}{}{}", front, number, behind);
                let found = fault(&text, MAX_DEPTH);
                assert_eq!(
                    found.as_ref().map(|e| e.offset),
                    at.map(|at| front.len() + at),
                    "{}",
                    text
                );
                if let Some(found) = &found {
                    assert_eq!(
                        (found.message.as_ref(), found.kind),
                        (strict::NUMBER_OUT_OF_RANGE, ParseErrorKind::Syntax)
                    );
                }
                if !arbitrary_precision {
                    assert_eq!(strict::read_json(&text).err(), found, "{}", text);
                }
            }
        }
        // Bytes that are no number are serde_json's to refuse, before a
        // number that the bytes show behind them.
        for (text, at) in [
            ("-", 1),
            ("-x", 1),
            ("01e400", 1),
            ("1.e400", 2),
            ("1e", 2),
            ("1e+", 3),
            ("--1e400", 1),
            ("1.5.e400", 3),
        ] {
            assert_eq!(ExtensionValue::parse(text).unwrap_err().offset(), Some(at), "{}", text);
        }
    }

    /// The key of a value is the value in one form.
    #[test]
    fn keys() {
        // Exponents that no i128 holds.
        let big = "1234567890123456789012345678901234567890";
        let huge = [
            format!("1e-{}", big),
            format!("123e-{}", big),
            format!("0.001e-{}", big),
            format!("0.001e-{}", "9".repeat(40)),
            format!("100e-1{}", "0".repeat(40)),
        ];
        let cases = [
            ("0", "0".to_owned()),
            ("-0", "0".to_owned()),
            ("0.000", "0".to_owned()),
            ("-0e-7", "0".to_owned()),
            ("0e99999999999999999999", "0".to_owned()),
            ("1", "1e0".to_owned()),
            ("-1", "-1e0".to_owned()),
            ("1.5", "1.5e0".to_owned()),
            ("150", "1.5e2".to_owned()),
            ("-0.009", "-9e-3".to_owned()),
            ("0.0120e+3", "1.2e1".to_owned()),
            ("12.5E-1", "1.25e0".to_owned()),
            ("100e-2", "1e0".to_owned()),
            ("1e007", "1e7".to_owned()),
            ("9007199254740993", "9.007199254740993e15".to_owned()),
            ("1e-99999999999999999999", "1e-99999999999999999999".to_owned()),
            ("10e-99999999999999999999", "1e-99999999999999999998".to_owned()),
            ("0.01e-99999999999999999998", "1e-100000000000000000000".to_owned()),
            (huge[0].as_str(), format!("1e-{}", big)),
            (huge[1].as_str(), format!("1.23e-{}88", &big[..38])),
            (huge[2].as_str(), format!("1e-{}93", &big[..38])),
            (huge[3].as_str(), format!("1e-1{}2", "0".repeat(39))),
            (huge[4].as_str(), format!("1e-{}8", "9".repeat(39))),
            ("true", "true".to_owned()),
            ("false", "false".to_owned()),
            ("[]", "[]".to_owned()),
            ("[null,1,[]]", "[null,1e0,[]]".to_owned()),
            ("{}", "{}".to_owned()),
            (r#"{"a":null}"#, "{}".to_owned()),
            (r#"{"b":2,"a":1,"c":null}"#, r#"{"a":1e0,"b":2e0}"#.to_owned()),
            (r#"{"a":{"b":null}}"#, r#"{"a":{}}"#.to_owned()),
            (
                r#"[{"b":[{"d":1,"c":2}],"a":null}]"#,
                r#"[{"b":[{"c":2e0,"d":1e0}]}]"#.to_owned(),
            ),
            // Names in the order of their code points, once their escapes
            // are decoded.
            (
                r#"{"\u00e9":1,"z":2,"\"":3}"#,
                "{\"\\\"\":3e0,\"z\":2e0,\"\u{e9}\":1e0}".to_owned(),
            ),
            (r#""\u00e9\/\u0041""#, "\"\u{e9}/A\"".to_owned()),
            (r#""\ud83d\ude00\uD83D\uDE00""#, "\"\u{1f600}\u{1f600}\"".to_owned()),
            (
                r#""\"\\\b\f\n\r\t\u0001\u001F\u007f""#,
                concat!(r#""\"\\\b\f\n\r\t\u0001\u001f"#, "\u{7f}\"").to_owned(),
            ),
        ];
        for (text, expected) in cases {
            assert_eq!(key(text), expected, "{}", text);
            // A key is JSON text, whose key it is itself.
            assert_eq!(key(&expected), expected, "{}", text);
        }
        // Debug shows the text and the key.
        assert_eq!(
            format!("{:?}", value(r#"{"b":1.0, "a":null}"#)),
            r#"ExtensionValue { text: "{\"b\":1.0,\"a\":null}", key: "{\"b\":1e0}" }"#
        );
    }

    /// Values compare by the equivalence of the specification, and their
    /// hashes agree.
    #[test]
    fn equivalence() {
        for (one, other, equivalent) in equivalent_values() {
            assert_eq!(equal(&one, &other), equivalent, "{} {}", one, other);
        }
    }

    /// A JSON value as the test below makes it, to write it in two ways
    /// that are equivalent.
    #[derive(Clone, Debug)]
    enum Json {
        Null,
        Bool(bool),
        /// Whether it is negative, its significant digits, the first and
        /// the last of which are not 0, and the exponent of the last one.
        Number(bool, String, i32),
        String(String),
        Array(Vec<Json>),
        Object(Vec<(String, Json)>),
    }

    /// The numbers of a xorshift generator.
    struct Random(u64);

    impl Random {
        /// A number below `bound`.
        fn below(&mut self, bound: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % bound as u64) as usize
        }
    }

    /// A string of what JSON escapes, of what it need not, and of more.
    fn string(random: &mut Random) -> String {
        const CHARS: [char; 11] = [
            'a',
            'Z',
            '"',
            '\\',
            '/',
            '\n',
            '\u{1}',
            '\u{7f}',
            '\u{e9}',
            '\u{2028}',
            '\u{1f600}',
        ];
        (0..random.below(5)).map(|_| CHARS[random.below(CHARS.len())]).collect()
    }

    /// A value with arrays and objects down to `depth`.
    fn make(random: &mut Random, depth: usize) -> Json {
        match random.below(if depth == 0 { 4 } else { 6 }) {
            0 => Json::Null,
            1 => Json::Bool(random.below(2) == 1),
            2 => {
                let length = 1 + random.below(20);
                let digit = |random: &mut Random, low: usize| char::from(b'0' + (low + random.below(10 - low)) as u8);
                let mut digits: String = (0..length).map(|at| digit(random, usize::from(at == 0))).collect();
                if length > 1 {
                    digits.pop();
                    digits.push(digit(random, 1));
                }
                Json::Number(random.below(2) == 1, digits, random.below(41) as i32 - 20)
            }
            3 => Json::String(string(random)),
            4 => Json::Array((0..random.below(4)).map(|_| make(random, depth - 1)).collect()),
            _ => {
                let mut names = HashSet::new();
                let mut members = Vec::new();
                for _ in 0..random.below(4) {
                    let name = string(random);
                    if names.insert(name.clone()) {
                        members.push((name, make(random, depth - 1)));
                    }
                }
                Json::Object(members)
            }
        }
    }

    /// `json` as plain JSON text.
    fn plain(json: &Json) -> String {
        match json {
            Json::Null => "null".to_owned(),
            Json::Bool(set) => set.to_string(),
            Json::Number(negative, digits, exponent) => {
                format!("{}{}e{}", if *negative { "-" } else { "" }, digits, exponent)
            }
            Json::String(string) => serde_json::to_string(string).unwrap(),
            Json::Array(elements) => format!("[{}]", elements.iter().map(plain).collect::<Vec<_>>().join(",")),
            Json::Object(members) => {
                let members: Vec<String> = members
                    .iter()
                    .map(|(name, value)| format!("{}:{}", plain(&Json::String(name.clone())), plain(value)))
                    .collect();
                format!("{{{}}}", members.join(","))
            }
        }
    }

    /// `json` written otherwise, as the same value: with whitespace, with
    /// escapes where none are needed and with other ones where they are,
    /// with numbers written with other digits and exponents, and with
    /// objects in another order, with fields that are null.
    fn other(json: &Json, random: &mut Random) -> String {
        const SPACES: [&str; 5] = ["", " ", "\n", "\t", "\r\n"];
        let space = |random: &mut Random| SPACES[random.below(SPACES.len())];
        let text = match json {
            Json::Null | Json::Bool(_) => plain(json),
            Json::Number(negative, digits, exponent) => {
                // The digits with zeros in front and behind, and a point
                // somewhere, which another exponent makes up for.
                let (front, behind) = (random.below(4), random.below(4));
                let all = format!("{}{}{}", "0".repeat(front), digits, "0".repeat(behind));
                let point = 1 + random.below(all.len());
                let integer = all[..point].trim_start_matches('0');
                let integer = if integer.is_empty() { "0" } else { integer };
                let fraction = &all[point..];
                let exponent = exponent - behind as i32 + fraction.len() as i32;
                let mut text = format!("{}{}", if *negative { "-" } else { "" }, integer);
                if !fraction.is_empty() {
                    text = format!("{}.{}", text, fraction);
                }
                if exponent != 0 || random.below(2) == 1 {
                    let e = if random.below(2) == 1 { "e" } else { "E" };
                    let sign = if exponent < 0 {
                        "-"
                    } else if random.below(2) == 1 {
                        "+"
                    } else {
                        ""
                    };
                    text = format!("{}{}{}{}{}", text, e, sign, "0".repeat(random.below(3)), exponent.abs());
                }
                text
            }
            Json::String(string) => {
                let mut text = String::from('"');
                for c in string.chars() {
                    let escape = |c: char, upper: bool| {
                        let mut escaped = String::new();
                        for unit in c.encode_utf16(&mut [0; 2]).iter() {
                            match upper {
                                true => write!(escaped, "\\u{:04X}", unit),
                                false => write!(escaped, "\\u{:04x}", unit),
                            }
                            .unwrap();
                        }
                        escaped
                    };
                    let upper = random.below(2) == 1;
                    match (c, random.below(3)) {
                        ('"', 0) => text.push_str("\\\""),
                        ('\\', 0) => text.push_str("\\\\"),
                        ('/', 0) => text.push_str("\\/"),
                        ('\n', 0) => text.push_str("\\n"),
                        ('"' | '\\' | '\n' | '\u{1}', _) => text.push_str(&escape(c, upper)),
                        (c, 1) => text.push_str(&escape(c, upper)),
                        (c, _) => text.push(c),
                    }
                }
                text.push('"');
                text
            }
            Json::Array(elements) => {
                let elements: Vec<String> = elements.iter().map(|element| other(element, random)).collect();
                format!("[{}{}]", elements.join(","), space(random))
            }
            Json::Object(members) => {
                let mut members: Vec<(String, Json)> = members.clone();
                for at in 0..random.below(3) {
                    members.push((format!("~{}", at), Json::Null));
                }
                for at in (1..members.len()).rev() {
                    members.swap(at, random.below(at + 1));
                }
                let members: Vec<String> = members
                    .iter()
                    .map(|(name, value)| {
                        let name = other(&Json::String(name.clone()), random);
                        format!("{}{}:{}", name, space(random), other(value, random))
                    })
                    .collect();
                format!("{{{}{}}}", members.join(","), space(random))
            }
        };
        format!("{}{}{}", space(random), text, space(random))
    }

    /// `json` with its first value that is no array and no object changed
    /// into one that is not equivalent, or None where it has none.
    fn changed(json: &Json) -> Option<Json> {
        match json {
            Json::Null => Some(Json::Bool(false)),
            Json::Bool(set) => Some(Json::Bool(!set)),
            Json::Number(negative, digits, exponent) => {
                let first = if digits.starts_with('9') { "1" } else { "9" };
                Some(Json::Number(*negative, format!("{}{}", first, &digits[1..]), *exponent))
            }
            Json::String(string) => Some(Json::String(format!("{}x", string))),
            Json::Array(elements) => elements.iter().enumerate().find_map(|(at, element)| {
                let mut elements = elements.clone();
                elements[at] = changed(element)?;
                Some(Json::Array(elements))
            }),
            Json::Object(members) => members.iter().enumerate().find_map(|(at, (_, value))| {
                let mut members = members.clone();
                members[at].1 = changed(value)?;
                Some(Json::Object(members))
            }),
        }
    }

    /// Values written in two ways that are equivalent have one key, and a
    /// value with a change has another one.
    #[test]
    fn equivalent_texts() {
        let mut random = Random(0x9e37_79b9_7f4a_7c15);
        for _ in 0..3000 {
            let json = make(&mut random, 4);
            // Null is no value.
            if matches!(json, Json::Null) {
                continue;
            }
            let text = plain(&json);
            let written = other(&json, &mut random);
            assert!(equal(&text, &written), "{} {}", text, written);
            let key = key(&text);
            assert_eq!(self::key(&key), key, "{}", text);
            if let Some(changed) = changed(&json) {
                let changed = plain(&changed);
                assert!(!equal(&text, &changed), "{} {}", text, changed);
            }
        }
    }
}
