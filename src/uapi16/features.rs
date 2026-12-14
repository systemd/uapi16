// SPDX-License-Identifier: LGPL-2.1-or-later
//! What a manifest says about itself in its root file object: the features
//! it records, the order it lists its file objects in and which files of
//! its tree it lists.

use std::fmt;
use std::ops::{BitAnd, BitOr, BitOrAssign};
use std::str::FromStr;

use crate::error::InvalidValue;

/// Makes the features from one table. An entry is a feature: its docs,
/// its constant, its number, counted from 1, and the name the
/// specification gives it, and the entries are in the order of the names.
/// The constants come of it, [`Features::COUNT`], which is how many
/// entries there are, and [`Features::NAMES`]. A new feature is one more
/// entry here and the field it stands for in the objects.
/// [`Features::checked`] holds the table to its order and its numbers
/// where the crate is built.
macro_rules! features {
    ($($(#[$docs:meta])+ $constant:ident = $number:literal, $name:literal;)+) => {
        $(
            $(#[$docs])+
            pub const $constant: Features = Features::single($number);
        )+

        /// How many features there are: the entries of the table. The set
        /// has a bit for each.
        const COUNT: usize = [$($name),+].len();

        /// Every single feature with its name, in the order of the names,
        /// which is the order of the table.
        const NAMES: [(Features, &'static str); Features::COUNT] = Features::checked([
            $((Features::$constant, $name),)+
        ]);
    };
}

/// The file system and partition table features a manifest records, which
/// its root file object lists in the field `features`.
///
/// A feature stands for fields of the file objects and of the root file
/// object: `mtime` for `mTimeNSec`, `device` for `major` and `minor`,
/// `fs-uuid` for `fsUUID`. An object carries the fields of the features its
/// manifest lists and no others. For some features the list also says what
/// a missing field means: with [`Features::HARDLINK`] a file object without
/// an `inodeToken` is not a hard link of another one, with
/// [`Features::USER_XATTR`] one without extended attributes has none, and
/// with [`Features::FS_LABEL`] a root file object without `fsLabel` is for
/// a file system without a label. With [`Features::READ_ONLY`] or the
/// feature of a single flag, such as [`Features::FLAG_HIDDEN`] or
/// [`Features::GPT_FLAG_NO_AUTO`], an object without the field has that
/// flag cleared. With [`Features::GPT_FLAGS`] a partition without
/// `gptFlags` has the flags of `readOnly`, `gptFlagNoAuto` and
/// `gptFlagGrowFileSystem` set where those are true, and no other
/// attribute flag, see [`GptPartition`](crate::GptPartition). Where the
/// list doesn't name the feature, nothing is known about these properties.
///
/// A manifest that does not list `features` records [`Features::DEFAULT`],
/// the features the specification gives such a manifest: `device`, `gid`,
/// `hardlink`, `mode`, `sha256`, `size`, `symlink` and `uid`.
///
/// ```
/// use uapi16::Features;
///
/// let features = Features::SIZE | Features::SHA256;
/// assert!(features.contains(Features::SIZE) && !features.contains(Features::MTIME));
/// assert_eq!(Features::from_names(["size", "sha256"]), Ok(features));
/// assert_eq!(features.names().collect::<Vec<_>>(), ["sha256", "size"]);
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Features([u64; Features::WORDS]);

impl Features {
    /// How many bits a word of the set has.
    const WORD_BITS: usize = u64::BITS as usize;
    /// How many words the set has: as many as its features need.
    const WORDS: usize = Features::COUNT.div_ceil(Features::WORD_BITS);

    features! {
        /// `device`: the numbers of device nodes, the fields `major` and
        /// `minor`.
        DEVICE = 9, "device";
        /// `fat-serial`: the volume serial number of a FAT or exFAT file
        /// system, the field `fatSerial`.
        FAT_SERIAL = 24, "fat-serial";
        /// `flag-append-only`: the inode flag append only, the field
        /// `flagAppendOnly`.
        FLAG_APPEND_ONLY = 16, "flag-append-only";
        /// `flag-archive`: the DOS attribute archive, the field `flagArchive`.
        FLAG_ARCHIVE = 15, "flag-archive";
        /// `flag-hidden`: the DOS attribute hidden, the field `flagHidden`.
        FLAG_HIDDEN = 13, "flag-hidden";
        /// `flag-immutable`: the inode flag immutable, the field
        /// `flagImmutable`.
        FLAG_IMMUTABLE = 17, "flag-immutable";
        /// `flag-no-atime`: the inode flag no atime updates, the field
        /// `flagNoAtime`.
        FLAG_NO_ATIME = 18, "flag-no-atime";
        /// `flag-no-cow`: the inode flag no copy on write, the field
        /// `flagNoCow`.
        FLAG_NO_COW = 19, "flag-no-cow";
        /// `flag-no-dump`: the inode flag no dump, the field `flagNoDump`.
        FLAG_NO_DUMP = 20, "flag-no-dump";
        /// `flag-system`: the DOS attribute system, the field `flagSystem`.
        FLAG_SYSTEM = 14, "flag-system";
        /// `fs-label`: the label of the file system, the field `fsLabel`.
        FS_LABEL = 23, "fs-label";
        /// `fs-uuid`: the UUID of the file system, the field `fsUUID`.
        FS_UUID = 22, "fs-uuid";
        /// `gid`: the owning group, the field `gid`.
        GID = 3, "gid";
        /// `gpt-disk-uuid`: the disk UUID of the partition table, the field
        /// `gptDiskUuid`.
        GPT_DISK_UUID = 28, "gpt-disk-uuid";
        /// `gpt-flag-grow-file-system`: the partition attribute flag grow file
        /// system, the field `gptFlagGrowFileSystem`.
        GPT_FLAG_GROW_FILE_SYSTEM = 31, "gpt-flag-grow-file-system";
        /// `gpt-flag-no-auto`: the partition attribute flag no auto, the field
        /// `gptFlagNoAuto`.
        GPT_FLAG_NO_AUTO = 30, "gpt-flag-no-auto";
        /// `gpt-flags`: the attribute flags of a partition, the field
        /// `gptFlags`.
        GPT_FLAGS = 29, "gpt-flags";
        /// `gpt-label`: the label of a partition, the field `gptLabel`.
        GPT_LABEL = 25, "gpt-label";
        /// `gpt-type-uuid`: the type UUID of a partition, the field
        /// `gptTypeUuid`.
        GPT_TYPE_UUID = 27, "gpt-type-uuid";
        /// `gpt-uuid`: the UUID of a partition, the field `gptUuid`.
        GPT_UUID = 26, "gpt-uuid";
        /// `group-name`: the name of the owning group, the field `groupName`.
        GROUP_NAME = 5, "group-name";
        /// `hardlink`: which file objects are names of one file, the field
        /// `inodeToken`.
        HARDLINK = 10, "hardlink";
        /// `mode`: the access mode, the field `mode`.
        MODE = 1, "mode";
        /// `mtime`: the modification time, the field `mTimeNSec`.
        MTIME = 11, "mtime";
        /// `read-only`: whether a file is read-only, the field `readOnly`.
        READ_ONLY = 21, "read-only";
        /// `sha256`: the hash of the data, the field `sha256`.
        SHA256 = 7, "sha256";
        /// `size`: the size of the data, the field `size`.
        SIZE = 6, "size";
        /// `symlink`: the targets of symbolic links, the field `contents` of
        /// file objects of the type `lnk`. Every one of them has its target in
        /// `contents` then, as a literal.
        SYMLINK = 8, "symlink";
        /// `uid`: the owning user, the field `uid`.
        UID = 2, "uid";
        /// `user-name`: the name of the owning user, the field `userName`.
        USER_NAME = 4, "user-name";
        /// `user-xattr`: the extended attributes of the `user` namespace, the
        /// key `user` of the field `extendedAttributes`.
        USER_XATTR = 12, "user-xattr";
    }

    /// No feature: the file objects carry names, inode types and the
    /// fields that belong to no feature.
    pub const NONE: Features = Features([0; Features::WORDS]);
    /// What a manifest records that does not list its features, as the
    /// specification says: the access mode, the owner, size and hash, the
    /// targets of symbolic links, device numbers and hard links.
    pub const DEFAULT: Features = Features::DEVICE
        .union(Features::GID)
        .union(Features::HARDLINK)
        .union(Features::MODE)
        .union(Features::SHA256)
        .union(Features::SIZE)
        .union(Features::SYMLINK)
        .union(Features::UID);
    /// Every feature.
    pub const ALL: Features = {
        let mut all = Features::NONE;
        let mut number = 1;
        while number <= Features::COUNT {
            all = all.union(Features::single(number));
            number += 1;
        }
        all
    };

    /// The one feature with the number `number`, counted from 1: the bit
    /// `number - 1` of the set. The table makes the constants with it,
    /// and an entry with a number that no feature has does not build.
    const fn single(number: usize) -> Features {
        assert!(number != 0 && number <= Features::COUNT);
        let bit = number - 1;
        let mut words = [0; Features::WORDS];
        words[bit / Features::WORD_BITS] = 1 << (bit % Features::WORD_BITS);
        Features(words)
    }

    /// `names`, every feature with its name, once it is held to what the
    /// table of the features promises: the names are in their order, each
    /// before the next, and no two entries have one number. An entry
    /// gives a number from 1 to the count of the entries, or
    /// [`Features::single`] refuses it, so every such number is there
    /// once. One pass over the entries. A table that breaks this does
    /// not build.
    const fn checked(
        names: [(Features, &'static str); Features::COUNT],
    ) -> [(Features, &'static str); Features::COUNT] {
        let mut seen = Features::NONE;
        let mut entry = 0;
        while entry < names.len() {
            let (feature, name) = names[entry];
            assert!(!seen.contains(feature), "two features have one number");
            seen = seen.union(feature);
            if entry > 0 {
                assert!(
                    Features::comes_before(names[entry - 1].1, name),
                    "the features are not in the order of their names"
                );
            }
            entry += 1;
        }
        names
    }

    /// Whether the name `first` comes before the name `second` in the
    /// order of their bytes, which is the order `features` lists them
    /// in.
    const fn comes_before(first: &str, second: &str) -> bool {
        let (first, second) = (first.as_bytes(), second.as_bytes());
        let mut at = 0;
        while at < first.len() && at < second.len() {
            if first[at] != second[at] {
                return first[at] < second[at];
            }
            at += 1;
        }
        first.len() < second.len()
    }

    /// Whether every feature of `features` is among these.
    pub const fn contains(self, features: Features) -> bool {
        let mut word = 0;
        while word < Features::WORDS {
            if self.0[word] & features.0[word] != features.0[word] {
                return false;
            }
            word += 1;
        }
        true
    }

    /// These features without those of `features`.
    #[must_use]
    pub const fn without(self, features: Features) -> Features {
        let mut words = self.0;
        let mut word = 0;
        while word < Features::WORDS {
            words[word] &= !features.0[word];
            word += 1;
        }
        Features(words)
    }

    /// These features and those of `features`.
    #[must_use]
    pub const fn union(self, features: Features) -> Features {
        let mut words = self.0;
        let mut word = 0;
        while word < Features::WORDS {
            words[word] |= features.0[word];
            word += 1;
        }
        Features(words)
    }

    /// The features with the names `names`, the names the specification
    /// has for them. A name that no feature has fails, and the error gives
    /// it back.
    pub fn from_names<'a>(names: impl IntoIterator<Item = &'a str>) -> Result<Features, InvalidValue> {
        names
            .into_iter()
            .try_fold(Features::NONE, |features, name| Ok(features | name.parse()?))
    }

    /// The names of the features as the specification has them, in the
    /// order of the strings, as `features` lists them.
    pub fn names(self) -> impl Iterator<Item = &'static str> {
        Features::NAMES
            .iter()
            .filter(move |(feature, _)| self.contains(*feature))
            .map(|&(_, name)| name)
    }

    /// Takes the name of a feature from the list of a manifest: one of the
    /// names of the specification. A name the specification does not have
    /// is None, which a reader passes over.
    pub(crate) fn listed(name: &str) -> Option<Features> {
        Features::NAMES
            .into_iter()
            .find(|(_, known)| *known == name)
            .map(|(feature, _)| feature)
    }
}

/// Has the table of the features evaluated, and with that checked, also
/// where nothing is compiled to code, as for `cargo check`.
const _: [(Features, &str); Features::COUNT] = Features::NAMES;

/// What the C API needs of the set beyond its public API: C has a number
/// for each feature.
#[cfg(feature = "capi")]
impl Features {
    /// How many features there are.
    pub(crate) const fn count() -> usize {
        Features::COUNT
    }
}

impl Default for Features {
    /// [`Features::DEFAULT`].
    fn default() -> Features {
        Features::DEFAULT
    }
}

impl BitOr for Features {
    type Output = Features;

    fn bitor(self, other: Features) -> Features {
        self.union(other)
    }
}

impl BitOrAssign for Features {
    fn bitor_assign(&mut self, other: Features) {
        *self = self.union(other);
    }
}

impl BitAnd for Features {
    type Output = Features;

    /// The features both have, those a tool that combines two manifests
    /// can keep.
    fn bitand(self, other: Features) -> Features {
        let mut words = self.0;
        for (word, other) in words.iter_mut().zip(other.0) {
            *word &= other;
        }
        Features(words)
    }
}

impl FromStr for Features {
    type Err = InvalidValue;

    /// The one feature with the name `name`, as the specification names
    /// it.
    fn from_str(name: &str) -> Result<Features, InvalidValue> {
        Features::listed(name).ok_or_else(|| InvalidValue::with_text("a feature of a manifest", name))
    }
}

impl fmt::Debug for Features {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Features(")?;
        for (i, name) in self.names().enumerate() {
            if i > 0 {
                f.write_str(" | ")?;
            }
            f.write_str(name)?;
        }
        f.write_str(")")
    }
}

/// The order a manifest lists its file objects in, which its root file
/// object declares in the field `order`.
///
/// A manifest that declares an order keeps to it, and a reader that relies
/// on it checks it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Order {
    /// `codepoint`: the names of the file objects strictly increase in the
    /// order of [`Name`](crate::Name).
    Codepoint,
}

impl Order {
    /// The value of `order` that declares this order.
    pub const fn as_str(self) -> &'static str {
        match self {
            Order::Codepoint => "codepoint",
        }
    }

    /// The order a value of `order` declares. A value the specification
    /// does not have declares none, as it asks.
    pub(crate) fn declared(value: &str) -> Option<Order> {
        (value == Order::Codepoint.as_str()).then_some(Order::Codepoint)
    }
}

impl fmt::Display for Order {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Which files of its tree a manifest lists, as the field `complete` of its
/// root file object declares.
///
/// A complete manifest lists every file of its tree, and so the directory
/// of every file object it lists. An incomplete one may leave out the file
/// objects of some files, directories among them. It says nothing of the
/// files it leaves out, not even whether they exist, except that the
/// directories its file objects are in do.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Complete {
    /// `yes`, which a root file object without the field declares as well:
    /// the manifest lists every file of its tree.
    #[default]
    Yes,
    /// `no-dir`: the manifest lists every file of its tree but the
    /// directories, and no directory but the root.
    NoDir,
    /// `no`, which any other string declares as well, as the specification
    /// asks: the manifest may leave out any file of its tree but the root,
    /// directories among them.
    No,
}

impl Complete {
    /// The value of `complete` that declares this.
    pub const fn as_str(self) -> &'static str {
        match self {
            Complete::Yes => "yes",
            Complete::NoDir => "no-dir",
            Complete::No => "no",
        }
    }

    /// What a value of `complete` declares. A string that is none of the
    /// three values declares [`Complete::No`], as the specification asks.
    pub(crate) fn declared(value: &str) -> Complete {
        let mut all = [Complete::Yes, Complete::NoDir].into_iter();
        all.find(|complete| complete.as_str() == value).unwrap_or(Complete::No)
    }
}

impl fmt::Display for Complete {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        // The names are in the order of the strings, as `features` lists
        // them, and every feature has one.
        let names: Vec<&str> = Features::ALL.names().collect();
        let mut sorted = names.clone();
        sorted.sort_unstable();
        assert_eq!(names, sorted);
        assert_eq!(names.len(), Features::NAMES.len());
        assert_eq!(Features::from_names(names.iter().copied()), Ok(Features::ALL));
        for (feature, name) in Features::NAMES {
            assert_eq!(name.parse(), Ok(feature));
            assert_eq!(Features::listed(name), Some(feature));
            assert_eq!(feature.names().collect::<Vec<_>>(), [name]);
        }
        assert_eq!(Features::from_names([]), Ok(Features::NONE));
        assert_eq!(Features::NONE.names().count(), 0);
        // Only the names of the specification, not the word systemd-manifest
        // has for sha256 on its command line.
        for unknown in [
            "",
            "Mode",
            "userXattr",
            "user_xattr",
            "flag-hidden ",
            "x",
            "hash",
            "readOnly",
            "gpt-flag",
        ] {
            let refused = InvalidValue::with_text("a feature of a manifest", unknown);
            assert_eq!(unknown.parse::<Features>(), Err(refused), "{:?}", unknown);
            assert_eq!(Features::listed(unknown), None, "{:?}", unknown);
        }
        // The error names the first name that is none.
        let e = Features::from_names(["size", "hash", "x"]).unwrap_err();
        assert_eq!(e.text(), Some("hash"));
        assert_eq!(e.to_string(), "'hash' is not a feature of a manifest");
    }

    #[test]
    fn the_default() {
        assert_eq!(
            Features::DEFAULT.names().collect::<Vec<_>>(),
            ["device", "gid", "hardlink", "mode", "sha256", "size", "symlink", "uid"]
        );
        assert_eq!(Features::default(), Features::DEFAULT);
    }

    #[test]
    fn sets() {
        let some = Features::from_names(["size", "sha256", "mtime", "size"]).unwrap();
        assert_eq!(some, Features::SIZE | Features::SHA256 | Features::MTIME);
        assert!(some.contains(Features::SIZE) && some.contains(Features::SIZE | Features::MTIME));
        assert!(!some.contains(Features::MODE) && !some.contains(Features::SIZE | Features::MODE));
        assert!(some.contains(Features::NONE) && Features::NONE.contains(Features::NONE));
        assert_eq!(some & Features::DEFAULT, Features::SIZE | Features::SHA256);
        let mut more = some;
        more |= Features::MODE;
        assert_eq!(more, some | Features::MODE);
        assert_eq!(format!("{:?}", some), "Features(mtime | sha256 | size)");
    }

    /// The order of the names is the order of their bytes: a name comes
    /// before every name it begins, and none before itself.
    #[test]
    fn name_order() {
        for (first, second) in [
            ("", "gid"),
            ("gid", "uid"),
            ("gid", "gpt-uuid"),
            ("gpt-flag-no-auto", "gpt-flags"),
            ("size", "sizes"),
        ] {
            assert!(first < second, "{} {}", first, second);
            assert!(Features::comes_before(first, second), "{} {}", first, second);
            assert!(!Features::comes_before(second, first), "{} {}", first, second);
        }
        assert!(!Features::comes_before("uid", "uid"));
        for names in Features::NAMES.windows(2) {
            assert!(Features::comes_before(names[0].1, names[1].1), "{:?}", names);
        }
    }

    /// The table as it is passes its check, and comes back as it went in.
    #[test]
    fn a_table_in_order() {
        assert_eq!(Features::checked(Features::NAMES), Features::NAMES);
    }

    /// A table whose names are not in their order is refused: the check
    /// that the crate is built with fails.
    #[test]
    #[should_panic(expected = "the features are not in the order of their names")]
    fn a_table_out_of_order() {
        let mut names = Features::NAMES;
        names.swap(0, 1);
        Features::checked(names);
    }

    /// So is one with the same name twice.
    #[test]
    #[should_panic(expected = "the features are not in the order of their names")]
    fn a_table_with_a_name_twice() {
        let mut names = Features::NAMES;
        names[1].1 = names[0].1;
        Features::checked(names);
    }

    /// And one in which two features have one number.
    #[test]
    #[should_panic(expected = "two features have one number")]
    fn a_table_with_a_number_twice() {
        let mut names = Features::NAMES;
        names[1].0 = names[0].0;
        Features::checked(names);
    }

    /// No feature has the number 0: the numbers count from 1.
    #[test]
    #[should_panic(expected = "number != 0 && number <= Features::COUNT")]
    fn no_feature_before_the_first() {
        Features::single(0);
    }

    /// And none has a number past the count of the features, so a table
    /// with as many numbers as entries, each once, has no gap.
    #[test]
    #[should_panic(expected = "number != 0 && number <= Features::COUNT")]
    fn no_feature_past_the_last() {
        Features::single(Features::COUNT + 1);
    }

    /// The feature with the number n is bit n - 1 of the set, the set has
    /// a bit for every feature and no other, and its operations work on
    /// every word of it.
    #[test]
    fn bits() {
        let single: Vec<Features> = (1..=Features::COUNT).map(Features::single).collect();
        assert_eq!(single.len(), Features::NAMES.len());
        for (bit, feature) in single.iter().enumerate() {
            let mut words = [0; Features::WORDS];
            words[bit / Features::WORD_BITS] = 1 << (bit % Features::WORD_BITS);
            assert_eq!(feature.0, words, "{:?}", feature);
            // It is one of the features that have a name.
            assert_eq!(feature.names().count(), 1, "{:?}", feature);
        }
        let all = single.iter().fold(Features::NONE, |all, feature| all | *feature);
        assert_eq!(all, Features::ALL);
        let bits: u32 = Features::ALL.0.iter().map(|word| word.count_ones()).sum();
        assert_eq!(bits as usize, Features::COUNT);
        for one in &single {
            assert!(Features::ALL.contains(*one) && !Features::NONE.contains(*one));
            assert!(!Features::ALL.without(*one).contains(*one));
            assert_eq!(Features::ALL.without(*one).union(*one), Features::ALL);
            for other in &single {
                let both = one.union(*other);
                assert!(both.contains(*one) && both.contains(*other));
                assert_eq!(one.contains(*other), one == other);
                assert_eq!(both & *one, *one);
                assert_eq!(both.without(*other).contains(*one), one != other);
                assert_eq!((*one & *other) == Features::NONE, one != other);
            }
        }
    }

    #[test]
    fn orders() {
        assert_eq!(Order::declared("codepoint"), Some(Order::Codepoint));
        for value in ["", "Codepoint", "alphabetical", "bytes", "codepoint "] {
            assert_eq!(Order::declared(value), None, "{:?}", value);
        }
        assert_eq!(Order::Codepoint.to_string(), "codepoint");
    }

    /// Each value of `complete` reads back as itself, and any other string
    /// as `no`.
    #[test]
    fn completeness() {
        for complete in [Complete::Yes, Complete::NoDir, Complete::No] {
            assert_eq!(Complete::declared(complete.as_str()), complete);
            assert_eq!(complete.to_string(), complete.as_str());
        }
        for value in ["", "Yes", "yes ", "true", "no_dir", "nodir", "partial"] {
            assert_eq!(Complete::declared(value), Complete::No, "{:?}", value);
        }
        assert_eq!(Complete::default(), Complete::Yes);
    }
}
