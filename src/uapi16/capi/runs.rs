// SPDX-License-Identifier: LGPL-2.1-or-later
//! [`Runs`], a list in order that an add changes in place.

use super::*;

/// How many entries a run holds at most. A run that grows past it is split
/// in two.
#[cfg(not(test))]
const RUN: usize = 1024;
/// Few, so that the tests split runs.
#[cfg(test)]
const RUN: usize = 4;

/// A list in order, such as the names of the extended attributes of an
/// object, in runs of at most [`RUN`] entries, with the number of the first
/// entry of each. An add moves the entries of one run and changes the
/// numbers of the runs after it, and an entry is found by its number with a
/// binary search. Entries move as their bytes, as in a Vec, so a string
/// that an entry owns stays where it is.
#[derive(Debug)]
pub(super) struct Runs<T> {
    runs: Vec<Vec<T>>,
    /// The number of the first entry of each run, counting from 0.
    starts: Vec<usize>,
}

/// Where an entry of [`Runs`] is, or goes.
#[derive(Clone, Copy, Debug)]
pub(super) struct Position {
    run: usize,
    at: usize,
}

impl<T> Runs<T> {
    /// The list of `entries`, which come in their order. A run takes half
    /// of what it holds at most, so that an add has room.
    pub(super) fn new(entries: impl Iterator<Item = T>) -> Runs<T> {
        let mut list = Runs {
            runs: Vec::new(),
            starts: Vec::new(),
        };
        for (number, entry) in entries.enumerate() {
            if list.runs.last().is_none_or(|run| run.len() == RUN / 2) {
                list.runs.push(Vec::new());
                list.starts.push(number);
            }
            list.runs.last_mut().expect("a run was made").push(entry);
        }
        list
    }

    /// Entry number `index`, counting from 0, if there is one.
    pub(super) fn get(&self, index: usize) -> Option<&T> {
        let run = self.starts.partition_point(|&start| start <= index).checked_sub(1)?;
        self.runs[run].get(index - self.starts[run])
    }

    /// Where the entry is that `order` finds, as binary searches of the
    /// runs and of a run do: Ok with its place, or Err with the place it
    /// goes, where there is none. `order` says how an entry is ordered
    /// against the one looked for.
    pub(super) fn search(&self, order: impl Fn(&T) -> Ordering) -> Result<Position, Position> {
        // The last run whose first entry does not come after the one looked
        // for, or the first run.
        let run = self.runs.partition_point(|run| order(&run[0]) != Ordering::Greater);
        let run = run.saturating_sub(1);
        let Some(entries) = self.runs.get(run) else {
            return Err(Position { run, at: 0 });
        };
        let place = |at| Position { run, at };
        entries.binary_search_by(order).map(place).map_err(place)
    }

    /// The entry at `place`, which [`Runs::search`] found.
    pub(super) fn at(&self, place: Position) -> &T {
        &self.runs[place.run][place.at]
    }

    /// The entry at `place`, which [`Runs::search`] found, to change it.
    pub(super) fn at_mut(&mut self, place: Position) -> &mut T {
        &mut self.runs[place.run][place.at]
    }

    /// Puts `entry` at `place`, where [`Runs::search`] said it goes.
    pub(super) fn insert(&mut self, place: Position, entry: T) {
        if self.runs.is_empty() {
            self.runs.push(Vec::new());
            self.starts.push(0);
        }
        let Position { run, at } = place;
        self.runs[run].insert(at, entry);
        for start in &mut self.starts[run + 1..] {
            *start += 1;
        }
        let entries = &mut self.runs[run];
        if entries.len() > RUN {
            let half = entries.split_off(entries.len() / 2);
            let start = self.starts[run] + entries.len();
            self.runs.insert(run + 1, half);
            self.starts.insert(run + 1, start);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Adds in every order, some of them twice, against a sorted Vec, and
    /// every entry by its number after each add, with runs that split.
    #[test]
    fn adds_in_any_order() {
        let mut list = Runs::new([10u32, 20, 30, 40, 50].into_iter());
        let mut model = vec![10u32, 20, 30, 40, 50];
        let added = (0..120u32).map(|i| i * 37 % 97).chain([10, 96, 0, 50]);
        for value in added {
            match list.search(|listed| listed.cmp(&value)) {
                Ok(place) => assert_eq!(*list.at(place), value),
                Err(place) => list.insert(place, value),
            }
            if let Err(at) = model.binary_search(&value) {
                model.insert(at, value);
            }
            for (index, value) in model.iter().enumerate() {
                assert_eq!(list.get(index), Some(value));
            }
            assert_eq!(list.get(model.len()), None);
            assert!(list.runs.iter().all(|run| !run.is_empty() && run.len() <= RUN));
        }
        assert!(list.runs.len() > 10);
        let empty: Runs<u32> = Runs::new([].into_iter());
        assert_eq!(empty.get(0), None);
        assert!(matches!(
            empty.search(|listed| listed.cmp(&1)),
            Err(Position { run: 0, at: 0 })
        ));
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

    /// Checks `list` against `model`, a sorted Vec of the same even
    /// numbers: no run is empty or longer than RUN, each start is the number
    /// of the first entry of its run, every entry is found by its number and
    /// by a search at that number, and a search puts every odd number where
    /// it goes in the model.
    fn check(list: &Runs<usize>, model: &[usize]) {
        assert_eq!(list.runs.len(), list.starts.len());
        let mut number = 0;
        for (run, entries) in list.runs.iter().enumerate() {
            assert!(
                !entries.is_empty() && entries.len() <= RUN,
                "run {} has {}",
                run,
                entries.len()
            );
            assert_eq!(list.starts[run], number, "start of run {}", run);
            number += entries.len();
        }
        assert_eq!(number, model.len());
        for (index, value) in model.iter().enumerate() {
            assert_eq!(list.get(index), Some(value));
            let place = list.search(|listed| listed.cmp(value)).unwrap();
            assert_eq!(list.starts[place.run] + place.at, index);
            assert_eq!(list.at(place), value);
        }
        assert_eq!(list.get(model.len()), None);
        assert_eq!(list.get(usize::MAX), None);
        let odds = model
            .iter()
            .map(|value| value - 1)
            .chain([model.last().map_or(1, |last| last + 1)]);
        for odd in odds {
            let place = list.search(|listed| listed.cmp(&odd)).unwrap_err();
            let goes = model.binary_search(&odd).unwrap_err();
            assert!(place.run < list.runs.len().max(1));
            let start = list.starts.get(place.run).copied().unwrap_or(0);
            assert_eq!(start + place.at, goes, "{}", odd);
        }
    }

    /// Lists of every size up to 40 that new() makes, then adds in random
    /// orders, of numbers that are there already among them, held against a
    /// sorted Vec after every add. Then long rows of adds to an empty list:
    /// in order, the other way round, and at both ends.
    #[test]
    fn against_a_model() {
        let mut random = Random(0x9e37_79b9_7f4a_7c15);
        let rounds = if cfg!(miri) { 1 } else { 400 };
        for _ in 0..rounds {
            let size = random.below(41);
            let mut model: Vec<usize> = (1..=size).map(|v| v * 64).collect();
            let mut list = Runs::new(model.clone().into_iter());
            check(&list, &model);
            let spread = 64 * (size + 2) / 2;
            for _ in 0..random.below(160) {
                let value = 2 * random.below(spread) + 2;
                match list.search(|listed| listed.cmp(&value)) {
                    Ok(place) => assert_eq!(*list.at(place), value),
                    Err(place) => list.insert(place, value),
                }
                if let Err(at) = model.binary_search(&value) {
                    model.insert(at, value);
                }
                check(&list, &model);
            }
        }
        let n = if cfg!(miri) { 40 } else { 3000 };
        for pattern in 0..3 {
            let mut list: Runs<usize> = Runs::new([].into_iter());
            let mut model = Vec::new();
            for i in 0..n {
                let value = match pattern {
                    0 => 2 * i + 2,
                    1 => 2 * (n - i) + 2,
                    _ if i % 2 == 0 => 2 * (n + i) + 2,
                    _ => 2 * (n - i) + 2,
                };
                let place = list.search(|listed| listed.cmp(&value)).unwrap_err();
                list.insert(place, value);
                let at = model.binary_search(&value).unwrap_err();
                model.insert(at, value);
                if i % 97 == 0 || i == n - 1 {
                    check(&list, &model);
                }
            }
        }
    }
}
