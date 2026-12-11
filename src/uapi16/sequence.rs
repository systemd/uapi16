// SPDX-License-Identifier: LGPL-2.1-or-later
//! The rules for the file objects of a manifest one after the other: which
//! fields each of them may have, and where it may come.

use std::fmt;

use crate::error::{Error, Field, ManifestProblem};
use crate::name::NamePair;
use crate::record_decoder::{Subject, Vacant};
use crate::{Complete, Features, FileObject, InodeType, Order, RootObject};

/// The check of the file objects of a manifest one after the other: what
/// it keeps of the objects up to the last one to check the next one
/// against.
///
/// The file objects of a manifest are in tree order: a directory comes
/// before the objects below it, and these come right after it. So the
/// directories more objects may still be in are the root, the directories
/// the last object is in, and the last object if it is a directory. The
/// name of the last object is all that has to be kept, at most
/// [`Name::MAX_LEN`](crate::Name::MAX_LEN) bytes. That also finds a name
/// that comes again right after the entries of the directory it names,
/// and with the code point ordering every name that comes twice.
///
/// A manifest that is not complete, see [`Complete`], may leave out the
/// objects of directories, and lists the objects below a directory it
/// leaves out together. So an object whose directory is not open is in a
/// directory that the manifest left out, which is open from then on, as are
/// the directories between it and the nearest one that was open. The check
/// still refuses an object below a file that is not a directory and that
/// comes right before it, and an object that comes right after objects
/// below it, as misplaced. Of the latter it can't tell whether it is a
/// directory that comes late, one that comes twice or a file that is not a
/// directory. With the code point order it finds everything else as well,
/// since the names have to increase. Without an order, it finds neither of
/// those where other objects come between, as `a/x` in `a, b, a/x` where
/// `a` is a file, or `a` in `a/x, b, a`, nor an object that comes back to a
/// directory after the objects of another one, as `a/y` in `a/x, b, a/y`,
/// nor a name that comes again later, as in `a/x, b, a/x`. Finding them
/// takes the names of the objects that came before, which grow with the
/// manifest. That is why the specification recommends that an incomplete
/// manifest declare the code point order.
#[derive(Debug)]
pub(crate) struct SequenceCheck {
    /// What the manifest records.
    features: Features,
    /// The order the manifest declares, which the objects have to be in.
    order: Option<Order>,
    /// Which files the manifest lists.
    complete: Complete,
    /// The name of the last file object. The root file object's is empty.
    last: String,
    /// The inode type of the last file object. The root file object is a
    /// directory.
    last_type: InodeType,
}

impl SequenceCheck {
    /// The check of the file objects of a manifest that records `features`,
    /// lists its file objects in `order` and lists the files `complete`
    /// says, after its root file object.
    pub(crate) fn new(features: Features, order: Option<Order>, complete: Complete) -> SequenceCheck {
        SequenceCheck {
            features,
            order,
            complete,
            last: String::new(),
            last_type: InodeType::Directory,
        }
    }

    /// What the manifest records.
    pub(crate) fn features(&self) -> Features {
        self.features
    }

    /// The name of the last file object, the empty one of the root before
    /// the first.
    pub(crate) fn last(&self) -> &str {
        &self.last
    }

    /// Checks the fields of the root file object `root`, which `subject`
    /// names: they have to be of features the manifest records. The error
    /// names the first field of a feature the manifest does not record.
    pub(crate) fn check_root_fields(&self, root: &RootObject, subject: Subject<'_>) -> Result<(), Error> {
        // As for a file object, see SequenceCheck::check_fields().
        if self.features.contains(root.stated_features()) {
            return Ok(());
        }
        self.check_features_listed(root.feature_fields(), subject)
    }

    /// Checks the fields of `object`, which `subject` names, against what
    /// the manifest records: they have to be of features the manifest
    /// records, the fields a reader filled in aside, and so do the fields
    /// `vacant` that its record states and that it does not keep. A
    /// symbolic link has its target in a manifest that records them, and
    /// the flags of a partition agree, see
    /// [`FileObject::check_partition_flags`]. The error names the first
    /// field of a feature the manifest does not record. Before all that, it
    /// refuses a directory in a manifest that lists no directories but the
    /// root, see [`Complete::NoDir`].
    pub(crate) fn check_fields(&self, object: &FileObject, vacant: Vacant, subject: Subject<'_>) -> Result<(), Error> {
        if self.complete == Complete::NoDir && object.inode_type() == InodeType::Directory {
            return Err(Error::manifest(
                ManifestProblem::DirectoryNotPermitted,
                subject.says("a directory is not permitted in a manifest whose 'complete' is 'no-dir'"),
            )
            .at(Field::Type));
        }
        // An object keeps the features it states, so they are held against
        // those of the manifest all at once, unless its record states fields
        // that it does not keep. Its fields are gone through only to name
        // the first one of a feature the manifest does not record, and to
        // look at those.
        if vacant != Vacant::NONE || !self.features.contains(object.stated_features()) {
            self.check_features_listed(object.feature_fields(vacant), subject)?;
        }
        let target = object.contents().iter().any(|contents| contents.literal().is_some());
        if self.features.contains(Features::SYMLINK) && object.inode_type() == InodeType::Symlink && !target {
            return Err(Error::manifest(
                ManifestProblem::NoTarget,
                subject.says("the manifest records the targets of symbolic links, but this one has none"),
            ));
        }
        object.check_partition_flags(self.features, subject)
    }

    /// Checks that the manifest records the feature of every one of
    /// `fields`, the fields of the object `subject` names that belong to a
    /// feature, each with its feature. The error names the first one it
    /// does not record.
    fn check_features_listed(
        &self,
        mut fields: impl Iterator<Item = (Field, Features)>,
        subject: Subject<'_>,
    ) -> Result<(), Error> {
        let Some((field, feature)) = fields.find(|(_, feature)| !self.features.contains(*feature)) else {
            return Ok(());
        };
        Err(Error::manifest(
            ManifestProblem::UnlistedFeature,
            subject.says(format_args!(
                "'{}' is a field of the feature '{}', which the manifest does not record",
                field,
                feature.names().next().unwrap_or_default()
            )),
        )
        .at(field))
    }

    /// Checks that `object`, the file object of the record with the number
    /// `record_number`, where that is known, which comes after the root
    /// file object, may come next, and makes it the last one.
    pub(crate) fn admit(&mut self, object: &FileObject, record_number: impl Into<Option<u64>>) -> Result<(), Error> {
        let name = object.name().as_str();
        let subject = Subject::new(object, record_number);
        let misplaced =
            |message: fmt::Arguments<'_>| Error::manifest(ManifestProblem::Misplaced, subject.says(message));
        let duplicate = || Error::manifest(ManifestProblem::DuplicateName, subject.says("the name is listed twice"));
        // The first byte in which the name differs from that of the last
        // object settles each of the checks, so the two names are looked
        // at once.
        let pair = NamePair::new(&self.last, name);
        if self.last_type != InodeType::Directory && pair.second_is_below_first() {
            return Err(misplaced(format_args!(
                "is below '{}', which is not a directory",
                self.last.escape_debug()
            )));
        }
        // A complete manifest lists every directory, before the objects in
        // it. One that is not opens a directory it left out with the first
        // object below it.
        if self.complete == Complete::Yes && !pair.second_is_in_open_directory(self.last_type) {
            let directory = object.name().parent().unwrap_or_default().as_str();
            return Err(misplaced(format_args!(
                "does not come right after the object of its directory '{}'",
                directory.escape_debug()
            )));
        }
        if pair.second_is_first() {
            return Err(duplicate());
        }
        // The last object is below this one. In a complete manifest, this
        // one is a directory it listed before. In one that is not, it can
        // also be a directory it left out so far, or a file that is not a
        // directory, which the check can't tell apart: it comes after
        // objects below it in any case.
        if pair.second_is_above_first() {
            return Err(match self.complete {
                Complete::Yes => duplicate(),
                _ => misplaced(format_args!(
                    "comes after '{}', which is below it",
                    self.last.escape_debug()
                )),
            });
        }
        if self.order == Some(Order::Codepoint) && pair.ordering().is_ge() {
            return Err(Error::manifest(
                ManifestProblem::OutOfOrder,
                subject.says(format_args!(
                    "comes after '{}', which it sorts before in the code point ordering",
                    self.last.escape_debug()
                )),
            ));
        }
        self.last.clear();
        self.last.push_str(name);
        self.last_type = object.inode_type();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorKind;
    use crate::testing::full_tree_names;
    use crate::{ContentsLocation, ContentsObject, FatSerial, Mode, Name, NameBuf, Uuid};
    use std::num::NonZeroU64;

    /// Gives an object a field.
    type Give<T> = fn(&mut T);

    fn object(name: &str, inode_type: InodeType) -> FileObject {
        let mut object = FileObject::new(NameBuf::new(name).unwrap());
        object.set_inode_type(inode_type);
        object
    }

    /// Admits the objects `names`, directories where they end in a slash,
    /// in a manifest that declares `order` and `complete`, and returns the
    /// problem of the first one that is not admitted. Each has its fields
    /// checked first, as a reader checks them.
    fn first_problem(order: Option<Order>, complete: Complete, names: &[&str]) -> Option<(usize, ManifestProblem)> {
        let mut check = SequenceCheck::new(Features::DEFAULT, order, complete);
        for (i, name) in names.iter().enumerate() {
            let object = match name.strip_suffix('/') {
                Some(dir) => object(dir, InodeType::Directory),
                None => object(name, InodeType::Regular),
            };
            let record_number = i as u64 + 1;
            let checked = check
                .check_fields(&object, Vacant::NONE, Subject::new(&object, record_number))
                .and_then(|()| check.admit(&object, record_number));
            if let Err(e) = checked {
                let ErrorKind::Manifest(problem) = e.kind() else {
                    panic!("{}", e);
                };
                return Some((i, problem));
            }
        }
        None
    }

    #[test]
    fn tree_order() {
        for names in [
            &["a/", "a/b/", "a/b/c", "a/d", "e"][..],
            &["a", "b", "c"],
            &["z/", "z/y/", "z/y/x/", "z/y/x/w", "a"],
            &["a-b", "a/", "a/x"],
        ] {
            assert_eq!(first_problem(None, Complete::Yes, names), None, "{:?}", names);
        }
        for (names, at) in [
            // A directory that is not listed, or whose entries ended.
            (&["a/x"][..], 0),
            (&["a/", "b", "a/x"], 2),
            (&["a/", "a/b/", "a/b/c", "a/d", "a/b/e"], 4),
            // A file is no directory.
            (&["a", "a/x"], 1),
            (&["a", "a/b/x"], 1),
        ] {
            assert_eq!(
                first_problem(None, Complete::Yes, names),
                Some((at, ManifestProblem::Misplaced)),
                "{:?}",
                names
            );
        }
    }

    #[test]
    fn repeated_names() {
        // The previous entry of the directory is found also after the
        // entries of a directory.
        for (names, at) in [
            (&["a", "a"][..], 1),
            (&["a/", "a/b/", "a/b/c", "a/b/"], 3),
            (&["d/", "d/x", "d/"], 2),
        ] {
            assert_eq!(
                first_problem(None, Complete::Yes, names),
                Some((at, ManifestProblem::DuplicateName)),
                "{:?}",
                names
            );
        }
        // Without an order a name that comes again later is not found.
        assert_eq!(first_problem(None, Complete::Yes, &["a", "b", "a"]), None);
        assert_eq!(
            first_problem(Some(Order::Codepoint), Complete::Yes, &["a", "b", "a"]),
            Some((2, ManifestProblem::OutOfOrder))
        );
    }

    #[test]
    fn codepoint_order() {
        let order = Some(Order::Codepoint);
        let first_problem = |names: &[&str]| first_problem(order, Complete::Yes, names);
        assert_eq!(first_problem(&["a/", "a/x", "a-b", "a0", "b/", "b/c"]), None);
        assert_eq!(
            first_problem(&["a-b", "a/", "a/x"]),
            Some((1, ManifestProblem::OutOfOrder))
        );
        assert_eq!(first_problem(&["b", "a"]), Some((1, ManifestProblem::OutOfOrder)));
        assert_eq!(first_problem(&["\u{ff61}", "\u{1f600}"]), None);
        assert_eq!(
            first_problem(&["\u{1f600}", "\u{ff61}"]),
            Some((1, ManifestProblem::OutOfOrder))
        );
    }

    /// A manifest that is not complete may leave out directories: an
    /// object whose directory is not open is in one that the manifest left
    /// out, which opens with it, as do the directories in between, and the
    /// objects below it come together. What is left is refused: an object
    /// below a file that is not a directory right before it, and one that
    /// comes right after objects below it, as misplaced, also where it is a
    /// directory that comes twice. With `no-dir` the manifest has no
    /// directory but the root.
    #[test]
    fn incomplete_manifests() {
        let codepoint = Some(Order::Codepoint);
        for complete in [Complete::NoDir, Complete::No] {
            for order in [None, codepoint] {
                for names in [
                    &["a/x"][..],
                    &["a/b/c/x", "a/b/c/y", "a/b/z", "a/y", "b", "c/d"],
                    &["a/x", "a/y/z", "a0"],
                ] {
                    assert_eq!(first_problem(order, complete, names), None, "{:?}", names);
                }
                for (names, at, problem) in [
                    // Below a file.
                    (&["a", "a/x"][..], 1, ManifestProblem::Misplaced),
                    (&["a", "a/b/x"], 1, ManifestProblem::Misplaced),
                    // After the objects below it.
                    (&["a/x", "a"], 1, ManifestProblem::Misplaced),
                    (&["a/b/x", "a"], 1, ManifestProblem::Misplaced),
                    (&["a/b/x", "a/b"], 1, ManifestProblem::Misplaced),
                    (&["x", "x"], 1, ManifestProblem::DuplicateName),
                    (&["a/x", "a/x"], 1, ManifestProblem::DuplicateName),
                ] {
                    assert_eq!(
                        first_problem(order, complete, names),
                        Some((at, problem)),
                        "{:?} {:?} {:?}",
                        complete,
                        order,
                        names
                    );
                }
                // Without an order an object below a file that is not a
                // directory and not right before it is not found, nor the
                // objects of a directory that come back after those of
                // another one, nor a name that comes again later. With the
                // code point order they are.
                for names in [&["a/x", "b", "a/y"][..], &["a", "b", "a/x"], &["a/x", "b", "a/x"]] {
                    let found = order.map(|_| (2, ManifestProblem::OutOfOrder));
                    assert_eq!(first_problem(order, complete, names), found, "{:?}", names);
                }
            }
        }
        // A manifest that lists directories where it has them, and leaves out
        // the others.
        for order in [None, codepoint] {
            for names in [
                &["a/", "a/b/x", "a/c", "d/e/f", "d/g/"][..],
                &["a/b/", "a/b/c/d", "a/e"],
            ] {
                assert_eq!(first_problem(order, Complete::No, names), None, "{:?}", names);
            }
            // A directory again, after the entries it had, is a directory
            // that comes too late as well.
            assert_eq!(
                first_problem(order, Complete::No, &["a/", "a/x", "a/"]),
                Some((2, ManifestProblem::Misplaced))
            );
            let found = order.map(|_| (2, ManifestProblem::OutOfOrder));
            assert_eq!(first_problem(order, Complete::No, &["a/", "b", "a/x"]), found);
        }
        // Without directories, wherever one comes.
        for names in [&["a/"][..], &["a/x", "a/"], &["b", "a/"], &["a/x", "b/"]] {
            assert_eq!(
                first_problem(codepoint, Complete::NoDir, names),
                Some((names.len() - 1, ManifestProblem::DirectoryNotPermitted)),
                "{:?}",
                names
            );
        }
    }

    /// The messages of what a check refuses in a manifest that is not
    /// complete.
    #[test]
    fn messages_of_incomplete_manifests() {
        let message = |complete: Complete, names: &[(&str, InodeType)]| {
            let mut check = SequenceCheck::new(Features::DEFAULT, None, complete);
            for (i, (name, inode_type)) in names.iter().enumerate() {
                let object = object(name, *inode_type);
                let record_number = i as u64 + 1;
                let checked = check
                    .check_fields(&object, Vacant::NONE, Subject::new(&object, record_number))
                    .and_then(|()| check.admit(&object, record_number));
                if let Err(e) = checked {
                    return (e.field(), e.to_string());
                }
            }
            panic!("{:?} was admitted", names);
        };
        let (file, dir) = (InodeType::Regular, InodeType::Directory);
        assert_eq!(
            message(Complete::No, &[("a", file), ("a/b/x", file)]),
            (None, "is below 'a', which is not a directory".to_string())
        );
        assert_eq!(
            message(Complete::Yes, &[("a", file), ("a/x", file)]),
            (None, "is below 'a', which is not a directory".to_string())
        );
        assert_eq!(
            message(Complete::No, &[("a/b/x", file), ("a", dir)]),
            (None, "comes after 'a/b/x', which is below it".to_string())
        );
        assert_eq!(
            message(Complete::NoDir, &[("a/x", file), ("a", dir)]),
            (
                Some(Field::Type),
                "a directory is not permitted in a manifest whose 'complete' is 'no-dir'".to_string()
            )
        );
        assert_eq!(
            message(Complete::Yes, &[("a/x", file)]),
            (
                None,
                "does not come right after the object of its directory 'a'".to_string()
            )
        );
    }

    /// What the specification says of an object of the name `name` and the
    /// type `name_type` right after one of the name `last` and the type
    /// `last_type`, in a manifest that declares `order` and `complete`, with
    /// the components of the names compared one by one.
    fn by_the_definition(
        (last, last_type): (&Name, InodeType),
        (name, name_type): (&Name, InodeType),
        order: Option<Order>,
        complete: Complete,
    ) -> Option<ManifestProblem> {
        let last: Vec<&str> = last.components().collect();
        let name: Vec<&str> = name.components().collect();
        let directory = &name[..name.len() - 1];
        // A manifest that lists no directories but the root has none.
        if complete == Complete::NoDir && name_type == InodeType::Directory {
            return Some(ManifestProblem::DirectoryNotPermitted);
        }
        // Nothing is below a file that is not a directory. Everything is
        // below the root, which is one.
        if last_type != InodeType::Directory && name.len() > last.len() && name.starts_with(&last) {
            return Some(ManifestProblem::Misplaced);
        }
        // The directories that are open: the root, those the last object
        // is in, and the last object itself if it is a directory. Where
        // the manifest is not complete, the directory of the object can be
        // one it leaves out, which the object opens.
        let open = last.starts_with(directory) && (last_type == InodeType::Directory || directory.len() < last.len());
        if complete == Complete::Yes && !open {
            return Some(ManifestProblem::Misplaced);
        }
        if name == last {
            return Some(ManifestProblem::DuplicateName);
        }
        // The name of a directory the last object is in. A complete
        // manifest listed that before the objects in it, so the name comes
        // twice. Any other manifest has it after objects below it.
        if last.starts_with(&name) {
            return Some(match complete {
                Complete::Yes => ManifestProblem::DuplicateName,
                _ => ManifestProblem::Misplaced,
            });
        }
        (order == Some(Order::Codepoint) && last >= name).then_some(ManifestProblem::OutOfOrder)
    }

    /// Every object of a name of a few components, a directory or not, may
    /// come after every other one where the specification says so, and only
    /// there, whatever the manifest declares in `complete`.
    #[test]
    fn checks_by_the_definition() {
        let names = full_tree_names(&["a", "ab", "a b", "a-b", "a.b", "\u{e9}"], 3);
        let types = [InodeType::Regular, InodeType::Directory];
        for complete in [Complete::Yes, Complete::NoDir, Complete::No] {
            for order in [None, Some(Order::Codepoint)] {
                for last in &names {
                    for last_type in types {
                        // The root is a directory, and a manifest that lists
                        // no directories has no other.
                        let directory = last_type == InodeType::Directory;
                        if (last.is_root() && !directory)
                            || (complete == Complete::NoDir && !last.is_root() && directory)
                        {
                            continue;
                        }
                        for name in names.iter().filter(|name| !name.is_root()) {
                            for name_type in types {
                                let mut check = SequenceCheck::new(Features::DEFAULT, order, complete);
                                check.last = last.to_string();
                                check.last_type = last_type;
                                let object = object(name.as_str(), name_type);
                                let problem = check
                                    .check_fields(&object, Vacant::NONE, Subject::new(&object, 1))
                                    .and_then(|()| check.admit(&object, 1))
                                    .err()
                                    .map(|e| e.kind());
                                let expected = by_the_definition((last, last_type), (name, name_type), order, complete);
                                assert_eq!(
                                    problem,
                                    expected.map(ErrorKind::Manifest),
                                    "{:?} {:?} {:?} {:?} {:?} {:?}",
                                    last,
                                    last_type,
                                    name,
                                    name_type,
                                    order,
                                    complete
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    /// Whether the name of the components `name` is below the directory of
    /// the components `directory`.
    fn is_below(name: &[&str], directory: &[&str]) -> bool {
        name.len() > directory.len() && name.starts_with(directory)
    }

    /// What the specification says of the objects `objects`, each the
    /// components of its name and whether it is a directory, in a manifest
    /// that declares `order` and `complete`, with every name in memory:
    /// whether they may come in this order.
    fn by_the_specification(objects: &[(Vec<&str>, bool)], order: Option<Order>, complete: Complete) -> bool {
        let names = || objects.iter().map(|(name, _)| name);
        let twice = names()
            .enumerate()
            .any(|(i, name)| names().skip(i + 1).any(|other| other == name));
        let listed_directory = complete == Complete::NoDir && objects.iter().any(|(_, directory)| *directory);
        let below_a_file = objects
            .iter()
            .any(|(file, directory)| !directory && names().any(|name| is_below(name, file)));
        // The objects below a directory, listed or not, come together, and
        // right after it where it is listed.
        let apart = objects
            .iter()
            .flat_map(|(name, directory)| (1..name.len() + usize::from(*directory)).map(move |n| &name[..n]))
            .any(|directory| {
                let below: Vec<usize> = (0..objects.len())
                    .filter(|&i| is_below(&objects[i].0, directory))
                    .collect();
                let together = below.windows(2).all(|pair| pair[1] == pair[0] + 1);
                let listed = names().position(|name| name.as_slice() == directory);
                !together || matches!((listed, below.first()), (Some(at), Some(&first)) if first != at + 1)
            });
        let not_listed = complete == Complete::Yes
            && names().any(|name| {
                (1..name.len()).any(|n| {
                    !objects
                        .iter()
                        .any(|(other, directory)| *directory && other.as_slice() == &name[..n])
                })
            });
        let unordered = order == Some(Order::Codepoint) && objects.windows(2).any(|pair| pair[0].0 >= pair[1].0);
        !(twice || listed_directory || below_a_file || apart || not_listed || unordered)
    }

    /// Every sequence of up to four objects with names of up to two
    /// components, and of up to three with names of up to three, against the
    /// specification with every name in memory: the check refuses an object
    /// only where the specification does, and with the code point order
    /// wherever it does. Without an order, an object that it takes and the
    /// specification doesn't is one that SequenceCheck says it doesn't find: a
    /// name that comes again later, and in a manifest that is not complete, an
    /// object below a file that is not a directory and not right before it,
    /// one after objects below it and not right after them, and one that comes
    /// back to a directory after the objects of another one.
    #[test]
    fn checks_by_the_specification() {
        for (pieces, depth, most) in [(&["a", "b", "a-b"][..], 2, 4), (&["a", "a-b"], 3, 3)] {
            let names = full_tree_names(pieces, depth);
            let objects: Vec<(Vec<&str>, bool)> = names
                .iter()
                .filter(|name| !name.is_root())
                .flat_map(|name| [false, true].map(|directory| (name.components().collect::<Vec<_>>(), directory)))
                .collect();
            for complete in [Complete::Yes, Complete::NoDir, Complete::No] {
                for order in [None, Some(Order::Codepoint)] {
                    // The sequences that both take, which go on.
                    let mut taken = vec![Vec::new()];
                    while let Some(sequence) = taken.pop() {
                        for object in &objects {
                            let next = [&sequence[..], std::slice::from_ref(object)].concat();
                            let listed: Vec<String> = next
                                .iter()
                                .map(|(name, directory)| name.join("/") + if *directory { "/" } else { "" })
                                .collect();
                            let listed: Vec<&str> = listed.iter().map(String::as_str).collect();
                            let checked = first_problem(order, complete, &listed);
                            let valid = by_the_specification(&next, order, complete);
                            if valid || checked.is_some() {
                                // Where both refuse, the check refuses the
                                // last object, as both took the others.
                                assert!(valid == checked.is_none(), "{:?} {:?} {:?}", complete, order, listed);
                                if valid && next.len() < most {
                                    taken.push(next);
                                }
                                continue;
                            }
                            let (name, _) = object;
                            let again = sequence.iter().any(|(other, _)| other == name);
                            let below_a_file = sequence
                                .iter()
                                .any(|(file, directory)| !directory && is_below(name, file));
                            let after_below = sequence.iter().any(|(other, _)| is_below(other, name));
                            let back = (1..name.len()).any(|n| {
                                let last = sequence.iter().rposition(|(other, _)| other.starts_with(&name[..n]));
                                last.is_some_and(|last| last + 1 < sequence.len())
                            });
                            let not_found =
                                again || (complete != Complete::Yes && (below_a_file || after_below || back));
                            assert!(
                                order.is_none() && not_found,
                                "{:?} {:?} {:?} was taken",
                                complete,
                                order,
                                listed
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn fields() {
        let check = SequenceCheck::new(Features::SIZE | Features::SYMLINK, None, Complete::Yes);
        let mut file = object("f", InodeType::Regular);
        file.set_size(Some(1));
        assert!(check.check_fields(&file, Vacant::NONE, Subject::new(&file, 1)).is_ok());
        // A field of a feature the manifest does not record is named.
        file.inode_mut().set_mtime_nsec(Some(1));
        let e = check
            .check_fields(&file, Vacant::NONE, Subject::new(&file, None))
            .unwrap_err();
        assert_eq!(
            (e.kind(), e.field()),
            (
                ErrorKind::Manifest(ManifestProblem::UnlistedFeature),
                Some(Field::MtimeNsec)
            )
        );
        assert_eq!(
            e.to_string(),
            "file object (f): 'mTimeNSec' is a field of the feature 'mtime', which the manifest does not record"
        );
        // The field the feature has: for the device numbers the one of the
        // two the object has, for symbolic links the target in `contents`.
        let none = SequenceCheck::new(Features::NONE, None, Complete::Yes);
        let cases: [(InodeType, Give<FileObject>, Field); 8] = [
            (
                InodeType::Regular,
                |o| o.inode_mut().set_mode(Some(Mode::new(0o644).unwrap())),
                Field::Mode,
            ),
            (InodeType::CharDevice, |o| o.set_major(Some(1)), Field::Major),
            (InodeType::BlockDevice, |o| o.set_minor(Some(1)), Field::Minor),
            (
                InodeType::Regular,
                |o| o.inode_mut().set_user_xattrs(Some(Default::default())),
                Field::ExtendedAttributes,
            ),
            (
                InodeType::Regular,
                |o| o.set_flag_hidden(Some(false)),
                Field::FlagHidden,
            ),
            (
                InodeType::Regular,
                |o| o.set_inode_token(NonZeroU64::new(1)),
                Field::InodeToken,
            ),
            (
                InodeType::Directory,
                |o| o.inode_mut().set_group_name(Some("g".into())),
                Field::GroupName,
            ),
            (
                InodeType::Symlink,
                |o| o.put_contents(vec![ContentsObject::new(ContentsLocation::Literal(b"t".to_vec()))]),
                Field::Contents,
            ),
        ];
        for (inode_type, set, field) in cases {
            let mut o = object("o", inode_type);
            set(&mut o);
            let e = none.check_fields(&o, Vacant::NONE, Subject::new(&o, 1)).unwrap_err();
            assert_eq!(e.field(), Some(field), "{:?}", o);
        }
        let link = object("l", InodeType::Symlink);
        let e = check
            .check_fields(&link, Vacant::NONE, Subject::new(&link, None))
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Manifest(ManifestProblem::NoTarget));
        assert!(e.to_string().starts_with("file object (l): "), "{}", e);
        let quiet = SequenceCheck::new(Features::SIZE, None, Complete::Yes);
        assert!(quiet.check_fields(&link, Vacant::NONE, Subject::new(&link, 2)).is_ok());
        // The root file object has the fields of features too.
        let mut root = RootObject::default();
        assert!(none.check_root_fields(&root, Subject::root(None)).is_ok());
        root.inode.set_uid(Some(0));
        let e = none.check_root_fields(&root, Subject::root(None)).unwrap_err();
        assert_eq!(
            (e.kind(), e.field()),
            (ErrorKind::Manifest(ManifestProblem::UnlistedFeature), Some(Field::Uid))
        );
        assert_eq!(
            e.to_string(),
            "root file object: 'uid' is a field of the feature 'uid', which the manifest does not record"
        );
    }

    /// Of several fields of features the manifest does not record, the
    /// error names the first: those of the object itself in the order of
    /// their names, then the DOS attributes, then the inode attributes and
    /// last the inode flags. Each field given here comes before those given
    /// before it.
    #[test]
    fn the_first_unlisted_field() {
        let none = SequenceCheck::new(Features::NONE, None, Complete::Yes);
        let mut object = object("o", InodeType::Regular);
        let fields: [(Give<FileObject>, Field); 14] = [
            (|o| o.inode_mut().set_flag_no_dump(Some(true)), Field::FlagNoDump),
            (
                |o| o.inode_mut().set_flag_append_only(Some(false)),
                Field::FlagAppendOnly,
            ),
            (|o| o.inode_mut().set_user_name(Some("u".into())), Field::UserName),
            (|o| o.inode_mut().set_read_only(Some(true)), Field::ReadOnly),
            (|o| o.inode_mut().set_mode(Some(Mode::new(0o444).unwrap())), Field::Mode),
            (
                |o| o.inode_mut().set_user_xattrs(Some(Default::default())),
                Field::ExtendedAttributes,
            ),
            (|o| o.set_flag_system(Some(true)), Field::FlagSystem),
            (|o| o.set_flag_archive(Some(false)), Field::FlagArchive),
            (|o| o.set_size(Some(1)), Field::Size),
            (|o| o.set_major(Some(1)), Field::Major),
            (|o| o.set_inode_token(NonZeroU64::new(1)), Field::InodeToken),
            (|o| o.gpt_or_insert_default().label = Some("l".into()), Field::GptLabel),
            (|o| o.gpt_or_insert_default().flags = Some(0), Field::GptFlags),
            (
                |o| o.gpt_or_insert_default().flag_grow_file_system = Some(false),
                Field::GptFlagGrowFileSystem,
            ),
        ];
        for (give, field) in fields {
            give(&mut object);
            let subject = Subject::new(&object, 1);
            assert_eq!(
                none.check_fields(&object, Vacant::NONE, subject).unwrap_err().field(),
                Some(field)
            );
        }
        let mut root = RootObject::default();
        let fields: [(Give<RootObject>, Field); 6] = [
            (|r| r.inode.set_flag_no_cow(Some(true)), Field::FlagNoCow),
            (|r| r.inode.set_uid(Some(0)), Field::Uid),
            (|r| r.inode.set_read_only(Some(false)), Field::ReadOnly),
            (
                |r| r.gpt_disk_uuid = Some(Uuid::new([1; Uuid::SIZE])),
                Field::GptDiskUuid,
            ),
            (|r| r.file_system.label = Some("ESP".into()), Field::FsLabel),
            (|r| r.file_system.fat_serial = Some(FatSerial(1)), Field::FatSerial),
        ];
        for (give, field) in fields {
            give(&mut root);
            let e = none.check_root_fields(&root, Subject::root(None)).unwrap_err();
            assert_eq!(e.field(), Some(field));
        }
    }
}
