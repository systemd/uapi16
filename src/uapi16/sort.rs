// SPDX-License-Identifier: LGPL-2.1-or-later
//! The sort of the manifest builder: records that come in any order go
//! out in the order of their keys, and records with the same key in the
//! order they came.
//!
//! It is an external merge sort. The records gather in memory, up to a
//! fixed size. Where a manifest is complete before that, they are sorted
//! there and nothing touches a disk. Otherwise they are sorted and written
//! to blocks of the scratch file as a run, see the module scratch, and the
//! next ones gather. In the end the runs and what is still in memory are
//! merged: the next record is always the smallest of those the runs have
//! next, which a heap of the runs finds. Each run is read through a buffer
//! of its own.
//!
//! A merge takes so many runs at once that their buffers fit into the
//! memory the records took. A sort that wrote more runs merges them in
//! passes first: runs that follow each other become one longer run, which
//! stands where they stood. A pass does not merge every run. It merges just
//! enough of them for the merges after it to be full ones, in a smaller
//! merge first and then in full ones, and leaves the other runs as they
//! are. So the memory is the fixed size and as much again for the buffers,
//! however many records there are. A record is written once and read once,
//! and once more for every pass it is in.
//!
//! Records with the same key stay in the order they came through all of
//! this: a merge takes the record of the earlier run first, a pass merges
//! only runs that follow each other, and what was in memory at the end
//! came last.
//!
//! What a merge has read of a run is not read again. Once it has read past
//! a block of a run, it gives the block back, and the scratch space punches
//! it where the file system can, and hands it out again before its file
//! grows. A pass writes the run it makes into the blocks its runs gave
//! back. So the scratch file takes about the room of the records also while
//! a pass writes them again, where the file system cannot punch holes too,
//! and it gives that room back while the manifest is written. A run takes
//! whole blocks, of which it fills the last one only as far as it goes: the
//! file can be up to a block longer than the records for every run, and
//! while a pass merges up to a block more for each run it reads and one for
//! the run it makes, which is little next to the 32 MiB of a run of the
//! builder. A file system can take more room for the file than its data
//! takes: xfs takes up to 8 GiB past the end of a file that grows at its
//! end, for what it expects to be written there. Once the passes are over
//! nothing is, and a hole past the end of the file gives that room back
//! before the last merge.
//!
//! Nothing here does an unbounded amount of work at once. Writing a run can
//! be done in parts, and so can what is to do before the first record goes
//! out. Then the merge hands out one record at a time. The records in
//! memory are sorted in one go, before they are written as a run and at the
//! end. That takes longer than a part of a run, but there are never more of
//! them than the fixed size of memory holds and the one record that went
//! over it. And a step of a merge reads more than its budget where the
//! buffers of its runs run low, a buffer of every run at most, see
//! [`Merge::prepare`].

use std::collections::VecDeque;
use std::io;
use std::mem;
use std::ops::Range;

use crate::scratch::{Block, Scratch};
use crate::{Name, MAX_RECORD_SIZE};

/// How many bytes of records gather in memory before they are written out
/// as a run, with what says where each starts.
const MEMORY_LIMIT: usize = 32 * 1024 * 1024;
/// How many bytes of a run memory holds while runs are merged.
const RUN_BUFFER_SIZE: usize = 64 * 1024;
/// How many runs are merged at once at most: as many as have their buffers
/// in the memory the records take.
const MOST_RUNS: usize = MEMORY_LIMIT / RUN_BUFFER_SIZE;
/// How many runs a merge takes at least: with fewer it leaves as many runs
/// as it found.
const FEWEST_RUNS: usize = 2;
/// How many bytes of a run are put together before they are written.
const WRITE_BUFFER_SIZE: usize = 256 * 1024;
/// What memory is first taken for records.
const FIRST_MEMORY: usize = 64 * 1024;
/// The size of what a record starts with: the length of its body in four
/// bytes and that of its key in two.
const HEADER_SIZE: usize = 6;
/// The longest key: a name.
const MAX_KEY_SIZE: usize = Name::MAX_LEN;
/// The longest body: twice what a record of a manifest may take. A file
/// object a writer takes is shorter than that, see the module packed: what
/// it has for a field is never a third longer here than in the record of
/// the manifest, but for the fixed part of a contents object, and an
/// object has few of those, and for the lengths in front of the name and
/// the value of an extension field. Those take 8 bytes where the record
/// takes 4, two quotes, a colon and a comma, so a record full of extension
/// fields is less than 1.6 times as long here.
pub(crate) const MAX_BODY_SIZE: usize = 2 * MAX_RECORD_SIZE;

/// An error for a scratch file that does not hold what was written to it.
fn damaged() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "a scratch file of the sort was changed")
}

/// The lengths of the body and of the key of the record that starts with
/// `header`.
fn lengths(header: [u8; HEADER_SIZE]) -> (usize, usize) {
    let [b0, b1, b2, b3, k0, k1] = header;
    (
        u32::from_le_bytes([b0, b1, b2, b3]) as usize,
        usize::from(u16::from_le_bytes([k0, k1])),
    )
}

/// The key and the body of the record that starts at `start` in `records`,
/// which this module wrote there.
fn record_at(records: &[u8], start: u32) -> (&[u8], &[u8]) {
    let record = &records[start as usize..];
    let (header, rest) = record.split_first_chunk().expect("a record has its header");
    let (body, key) = lengths(*header);
    (&rest[..key], &rest[key..key + body])
}

/// Where the bytes that are `at` bytes into a run are, whose blocks are of
/// `size` bytes: which of its blocks they are in, and how far into it.
fn place(at: u64, size: u64) -> io::Result<(usize, u64)> {
    let index = usize::try_from(at / size).map_err(|_| damaged())?;
    Ok((index, at % size))
}

/// How many of `wanted` bytes fit into a block of `size` bytes from
/// `offset` on.
fn fitting(wanted: usize, size: u64, offset: u64) -> usize {
    wanted.min(usize::try_from(size - offset).unwrap_or(usize::MAX))
}

/// A run: records in order, one behind the other in the blocks of the
/// scratch file it has, the last of which it fills as far as it goes.
#[derive(Debug, Default)]
struct Run {
    blocks: Vec<Block>,
    /// How many bytes the run has.
    len: u64,
}

impl Run {
    /// Writes `data` behind what the run has, into its last block and into
    /// blocks it takes from `scratch` once that is full. A write that fails
    /// leaves the run as long as it was, with the blocks it took, which the
    /// same bytes go into when they are written again.
    fn append(&mut self, scratch: &mut Scratch, data: &[u8]) -> io::Result<()> {
        let size = scratch.block_size();
        let (mut at, mut rest) = (self.len, data);
        while !rest.is_empty() {
            let (index, offset) = place(at, size)?;
            if index == self.blocks.len() {
                self.blocks.push(scratch.take_block()?);
            }
            let block = self.blocks.get(index).ok_or_else(damaged)?;
            let (now, later) = rest.split_at(fitting(rest.len(), size, offset));
            scratch.write_block(block, offset, now)?;
            at += now.len() as u64;
            rest = later;
        }
        self.len = at;
        Ok(())
    }

    /// Gives the blocks of the run back to `scratch`.
    fn give_back(self, scratch: &mut Scratch) {
        for block in self.blocks {
            scratch.give_block(block);
        }
    }
}

/// A run that is being written.
#[derive(Debug)]
struct RunWriter {
    /// How many of the records, in order, are in the run.
    written: usize,
    /// The run, as far as it is written.
    run: Run,
    /// The records that are written next.
    pending: Vec<u8>,
}

/// How much memory a sort takes, and how it merges.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SortLimits {
    /// How many bytes of records gather in memory.
    pub(crate) memory: usize,
    /// How many bytes of each run memory holds in a merge.
    pub(crate) run_buffer_size: usize,
    /// How many bytes of a run are written at a time.
    pub(crate) write_buffer_size: usize,
    /// How many runs are merged at once at most.
    pub(crate) runs: usize,
}

impl SortLimits {
    /// How many bytes of a run a merge holds in memory: what the limits
    /// say, and the header and the key of a record at least.
    fn buffer_size(&self) -> usize {
        self.run_buffer_size.max(HEADER_SIZE + MAX_KEY_SIZE)
    }

    /// How many runs a merge takes at once at most: what the limits say,
    /// and as many as a merge takes at least.
    fn most_runs(&self) -> usize {
        self.runs.max(FEWEST_RUNS)
    }
}

/// Takes records in any order, see the documentation of this module.
#[derive(Debug)]
pub(crate) struct Sorter {
    /// The records that are not in a run yet, one behind the other: each
    /// with its header, its key and its body.
    records: Vec<u8>,
    /// Where each of them starts.
    starts: Vec<u32>,
    /// The runs, in the order they were written.
    runs: Vec<Run>,
    run_writer: Option<RunWriter>,
    limits: SortLimits,
}

impl Sorter {
    /// A sort without records, which takes no room yet.
    pub(crate) fn new() -> Sorter {
        Sorter::with_limits(SortLimits {
            memory: MEMORY_LIMIT,
            run_buffer_size: RUN_BUFFER_SIZE,
            write_buffer_size: WRITE_BUFFER_SIZE,
            runs: MOST_RUNS,
        })
    }

    /// A sort that takes as much memory as `limits` says.
    pub(crate) fn with_limits(limits: SortLimits) -> Sorter {
        Sorter {
            records: Vec::new(),
            starts: Vec::new(),
            runs: Vec::new(),
            run_writer: None,
            limits,
        }
    }

    /// Sorts where the records start by their keys. Records with the same
    /// key stay in the order they came, which is that of where they
    /// start.
    fn sort(records: &[u8], starts: &mut [u32]) {
        starts.sort_unstable_by(|&one, &other| {
            let (key, other_key) = (record_at(records, one).0, record_at(records, other).0);
            key.cmp(other_key).then(one.cmp(&other))
        });
    }

    /// Whether the records in memory have reached their limit.
    fn is_full(&self) -> bool {
        self.records.len() + size_of_val(&self.starts[..]) >= self.limits.memory
    }

    /// Does a part of what is to do before another record is taken, and
    /// returns whether it is done: once the records in memory have reached
    /// their limit, they are sorted and written to blocks of the scratch
    /// file as a run. `budget` is about how many bytes are written for it
    /// now: the records are sorted in one go before the first of them are
    /// written, see the documentation of this module. The blocks come from
    /// `scratch`, and the first one makes its file.
    ///
    /// A caller that works in steps calls this until it returns true
    /// before it pushes a record. [`Sorter::push`] does all that is left of
    /// it at once. A block that cannot be taken or written fails this and
    /// leaves the sort as it was: what failed to be written is written when
    /// the run is written on.
    pub(crate) fn make_room(&mut self, scratch: &mut Scratch, budget: u64) -> io::Result<bool> {
        if self.run_writer.is_none() {
            if !self.is_full() {
                return Ok(true);
            }
            // Without a budget nothing is done, also not the sorting.
            if budget == 0 {
                return Ok(false);
            }
            Sorter::sort(&self.records, &mut self.starts);
            self.run_writer = Some(RunWriter {
                written: 0,
                run: Run::default(),
                pending: Vec::with_capacity(self.limits.write_buffer_size),
            });
        }
        let mut left = budget;
        self.write_run(scratch, &mut left)
    }

    /// Goes on writing the run that is being written until it is written to
    /// its end or `left` is used up, and returns whether it is written.
    /// `left` is how many bytes may still be written.
    fn write_run(&mut self, scratch: &mut Scratch, left: &mut u64) -> io::Result<bool> {
        let Some(run_writer) = &mut self.run_writer else {
            return Err(damaged());
        };
        while run_writer.written < self.starts.len() {
            if *left == 0 {
                return Ok(false);
            }
            // Something is always written, however small the budget.
            let most = usize::try_from(*left)
                .unwrap_or(usize::MAX)
                .min(self.limits.write_buffer_size);
            run_writer.pending.clear();
            let mut gathered = run_writer.written;
            while gathered < self.starts.len() && (run_writer.pending.len() < most || gathered == run_writer.written) {
                let (key, body) = record_at(&self.records, self.starts[gathered]);
                let start = self.starts[gathered] as usize;
                run_writer
                    .pending
                    .extend_from_slice(&self.records[start..start + HEADER_SIZE + key.len() + body.len()]);
                gathered += 1;
            }
            run_writer.run.append(scratch, &run_writer.pending)?;
            run_writer.written = gathered;
            *left = left.saturating_sub(run_writer.pending.len() as u64);
        }
        self.runs.push(mem::take(&mut run_writer.run));
        self.run_writer = None;
        self.records.clear();
        self.records.shrink_to(self.limits.memory);
        self.starts.clear();
        Ok(true)
    }

    /// Takes the record with the key `key` and the body `body`. The key is
    /// at most as long as a name and the body at most [`MAX_BODY_SIZE`] bytes.
    /// Longer ones are refused as invalid input.
    pub(crate) fn push(&mut self, scratch: &mut Scratch, key: &[u8], body: &[u8]) -> io::Result<()> {
        let (Ok(key_len), Ok(body_len)) = (u16::try_from(key.len()), u32::try_from(body.len())) else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        if key.len() > MAX_KEY_SIZE || body.len() > MAX_BODY_SIZE {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        while !self.make_room(scratch, u64::MAX)? {}
        let start = u32::try_from(self.records.len()).map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
        // The memory for the records doubles up to its limit, and takes
        // what the one record needs that goes over it.
        let size = HEADER_SIZE + key.len() + body.len();
        if self.records.capacity() - self.records.len() < size {
            let doubled = (self.records.capacity() * 2).clamp(FIRST_MEMORY, self.limits.memory.max(FIRST_MEMORY));
            let capacity = doubled.max(self.records.len() + size);
            self.records.reserve_exact(capacity - self.records.len());
        }
        self.records.extend_from_slice(&body_len.to_le_bytes());
        self.records.extend_from_slice(&key_len.to_le_bytes());
        self.records.extend_from_slice(key);
        self.records.extend_from_slice(body);
        self.starts.push(start);
        Ok(())
    }

    /// Ends the sort: no more records come, and those that came go out
    /// through the merge this returns. Nothing is done for that yet. A run
    /// that is half written is written to its end, what is still in memory
    /// is sorted there, and the runs are read by [`Merge::prepare`].
    pub(crate) fn finish(self) -> Merge {
        Merge {
            limits: self.limits,
            sorter: Some(self),
            passes: None,
            last: RunMerge::default(),
            memory: InMemory::default(),
            taken: None,
            body: Vec::new(),
            failed: false,
        }
    }

    /// Gives the blocks of the runs back to `scratch`, those of the run that
    /// is being written as well.
    fn give_back(self, scratch: &mut Scratch) {
        for run in self.runs {
            run.give_back(scratch);
        }
        if let Some(run_writer) = self.run_writer {
            run_writer.run.give_back(scratch);
        }
    }
}

/// The passes of a sort that wrote more runs than a merge takes at once,
/// see the documentation of this module. A pass goes over the runs in the
/// order of their records and merges runs that follow each other into one
/// run each, from the first run on, until as many runs are left as it is
/// to leave. The runs behind those stay as they are.
#[derive(Debug)]
struct Passes {
    /// The runs in the order of their records. While a pass is under way,
    /// the runs it made come first, up to `made`, and the runs it did not
    /// get to yet start at `next`. Those in between were merged, and have
    /// no blocks any more.
    runs: Vec<Run>,
    made: usize,
    next: usize,
    /// How many runs the pass that is under way leaves.
    target: usize,
    /// How many runs a merge takes at once at most.
    most: usize,
    /// The merge that is under way.
    merge: Option<PassMerge>,
}

impl Passes {
    /// The passes over the runs `runs` of a sort that merges as `limits`
    /// says. There are none where the runs are few enough for one merge.
    fn new(runs: Vec<Run>, limits: &SortLimits) -> Passes {
        Passes {
            // No pass is under way: the first one begins with the first
            // merge that is asked for.
            target: runs.len(),
            runs,
            made: 0,
            next: 0,
            most: limits.most_runs(),
            merge: None,
        }
    }

    /// How many runs there are: those the pass that is under way made, and
    /// those it did not get to yet.
    fn count(&self) -> usize {
        self.made + (self.runs.len() - self.next)
    }

    /// How many runs a pass leaves that finds `runs` runs, which are more
    /// than `most`, the most a merge takes at once: the largest power of
    /// `most` below `runs`. Then every merge after the pass is a full one:
    /// the last merge of `most` runs, the `most` merges of a pass before
    /// it, and so on.
    fn target(runs: usize, most: usize) -> usize {
        let mut target = most;
        while let Some(larger) = target.checked_mul(most).filter(|&larger| larger < runs) {
            target = larger;
        }
        target
    }

    /// Which of the runs the next merge takes, or nothing once the runs
    /// are few enough for one merge.
    ///
    /// A merge of n runs leaves n - 1 runs fewer. So a pass gets to the
    /// number of runs it leaves in full merges, but for what the runs it
    /// has to lose are not a multiple of: a smaller merge loses those, and
    /// it comes first.
    fn next_merge(&mut self) -> Option<Range<usize>> {
        if self.count() == self.target {
            // The pass is over. The runs it made stand where those stood
            // that they were made of.
            self.runs.drain(self.made..self.next);
            (self.made, self.next) = (0, 0);
            if self.runs.len() <= self.most {
                return None;
            }
            self.target = Passes::target(self.runs.len(), self.most);
        }
        let over = self.count() - self.target;
        let size = match over % (self.most - 1) {
            0 => self.most,
            rest => rest + 1,
        };
        let merged = self.next..self.next + size;
        self.next = merged.end;
        Some(merged)
    }

    /// Takes the run `run`, which a merge made, in place of the runs that
    /// merge took.
    fn put(&mut self, run: Run) {
        self.runs[self.made] = run;
        self.made += 1;
    }

    /// Goes on with the passes until they are over or `left` is used up,
    /// and returns the runs that are left once they are over: few enough
    /// for one merge, in the order of their records. `left` is how many
    /// bytes may still be read from the runs. The merge that is under way
    /// stays here, also where it fails, with the blocks it has.
    fn advance(&mut self, scratch: &mut Scratch, limits: &SortLimits, left: &mut u64) -> io::Result<Option<Vec<Run>>> {
        loop {
            let mut merge = match self.merge.take() {
                Some(merge) => merge,
                None => match self.next_merge() {
                    Some(merged) => PassMerge::new(self.runs[merged].iter_mut().map(mem::take).collect(), limits),
                    None => return Ok(Some(mem::take(&mut self.runs))),
                },
            };
            match merge.advance(scratch, limits, left) {
                Ok(Some(run)) => self.put(run),
                done => {
                    self.merge = Some(merge);
                    return done.map(|_| None);
                }
            }
        }
    }

    /// Gives the blocks of every run back to `scratch`, those of the merge
    /// that is under way as well.
    fn give_back(self, scratch: &mut Scratch) {
        for run in self.runs {
            run.give_back(scratch);
        }
        if let Some(merge) = self.merge {
            merge.give_back(scratch);
        }
    }
}

/// A merge of a pass: runs that follow each other become one run, which is
/// written to blocks of the scratch file.
#[derive(Debug)]
struct PassMerge {
    runs: RunMerge,
    /// The run that is written, as far as it is written.
    made: Run,
    /// The records that are written next.
    pending: Vec<u8>,
}

impl PassMerge {
    /// A merge of the runs `runs`.
    fn new(runs: Vec<Run>, limits: &SortLimits) -> PassMerge {
        PassMerge {
            runs: RunMerge::new(runs, limits),
            made: Run::default(),
            pending: Vec::with_capacity(limits.write_buffer_size),
        }
    }

    /// Goes on with the merge until all records are in the new run or
    /// `left` is used up, and returns the run once they are. `left` is how
    /// many bytes may still be read from the runs. Each record is read and
    /// written once, the latter into blocks the runs gave back where there
    /// are such.
    fn advance(&mut self, scratch: &mut Scratch, limits: &SortLimits, left: &mut u64) -> io::Result<Option<Run>> {
        if !self.runs.open(scratch, left)? {
            return Ok(None);
        }
        while *left > 0 {
            let most = usize::try_from(*left)
                .unwrap_or(usize::MAX)
                .min(limits.write_buffer_size);
            self.pending.clear();
            // Something is always written, however small the budget.
            while self.pending.len() < most || self.pending.is_empty() {
                let Some(run) = self.runs.top() else {
                    break;
                };
                self.runs.readers[run].copy_record(scratch, &mut self.pending)?;
                self.runs.advance_top(scratch)?;
            }
            // No record was left.
            if self.pending.is_empty() {
                return Ok(Some(mem::take(&mut self.made)));
            }
            self.made.append(scratch, &self.pending)?;
            *left = left.saturating_sub(self.pending.len() as u64);
        }
        Ok(None)
    }

    /// Gives the blocks of the runs and of the run it makes back to
    /// `scratch`.
    fn give_back(self, scratch: &mut Scratch) {
        self.runs.give_back(scratch);
        self.made.give_back(scratch);
    }
}

/// A run as a merge reads it: from front to back, a buffer at a time.
#[derive(Debug)]
struct RunReader {
    /// The blocks of the run that were not given back: those from the one
    /// the bytes behind those of the buffer are in on.
    blocks: VecDeque<Block>,
    /// How many blocks of the run were given back, which were all in front
    /// of those.
    given_back: u64,
    /// Where the bytes behind those of the buffer are in the run.
    at: u64,
    /// How many bytes the run has.
    len: u64,
    /// The bytes of the run that were read and not used yet, from `read`
    /// on.
    buffer: Vec<u8>,
    read: usize,
    /// How many bytes the buffer holds at most.
    size: usize,
    /// The header and the key of the record the run has next.
    header: [u8; HEADER_SIZE],
    key: Vec<u8>,
    /// The length of its body, which comes next in the run.
    body: usize,
}

impl RunReader {
    /// What reads the run `run` through a buffer of `size` bytes.
    fn new(run: Run, size: usize) -> RunReader {
        RunReader {
            blocks: run.blocks.into(),
            given_back: 0,
            at: 0,
            len: run.len,
            buffer: Vec::new(),
            read: 0,
            size,
            header: [0; HEADER_SIZE],
            key: Vec::new(),
            body: 0,
        }
    }

    /// How many bytes of the run are not used yet.
    fn left(&self) -> u64 {
        (self.buffer.len() - self.read) as u64 + (self.len - self.at)
    }

    /// Fills `buffer` with what the run has `at` bytes into it, from
    /// `blocks`, the blocks of the run but for the first `given_back`.
    fn read_at(
        scratch: &Scratch,
        blocks: &VecDeque<Block>,
        given_back: u64,
        mut buffer: &mut [u8],
        mut at: u64,
    ) -> io::Result<()> {
        let size = scratch.block_size();
        while !buffer.is_empty() {
            let (index, offset) = place(at, size)?;
            let kept = index.checked_sub(usize::try_from(given_back).map_err(|_| damaged())?);
            let block = kept.and_then(|index| blocks.get(index)).ok_or_else(damaged)?;
            let part = fitting(buffer.len(), size, offset);
            let (now, later) = mem::take(&mut buffer).split_at_mut(part);
            scratch.read_block(block, offset, now)?;
            at += now.len() as u64;
            buffer = later;
        }
        Ok(())
    }

    /// Gives the blocks of the run back to `scratch` that were read to
    /// their ends: what is in them is in the buffer or went out. Those are
    /// the blocks in front of the one the bytes behind the buffer are in,
    /// and every block once the run is read to its end.
    fn release(&mut self, scratch: &mut Scratch) {
        let read = if self.at == self.len {
            u64::MAX
        } else {
            self.at / scratch.block_size()
        };
        while self.given_back < read {
            let Some(block) = self.blocks.pop_front() else {
                break;
            };
            scratch.give_block(block);
            self.given_back += 1;
        }
    }

    /// Makes the buffer hold the next `size` bytes of the run, which is at
    /// most what a buffer holds. A run that ends before that was changed.
    fn fill(&mut self, scratch: &mut Scratch, size: usize) -> io::Result<()> {
        if self.buffer.len() - self.read >= size {
            return Ok(());
        }
        if self.left() < size as u64 {
            return Err(damaged());
        }
        self.buffer.drain(..self.read);
        self.read = 0;
        let have = self.buffer.len();
        // As much as the buffer holds, or what is left of the run.
        let more = (self.size - have).min(usize::try_from(self.len - self.at).unwrap_or(usize::MAX));
        self.buffer.resize(have + more, 0);
        RunReader::read_at(
            scratch,
            &self.blocks,
            self.given_back,
            &mut self.buffer[have..],
            self.at,
        )?;
        self.at += more as u64;
        self.release(scratch);
        Ok(())
    }

    /// Reads the header and the key of the next record, and returns
    /// whether there is one.
    fn next_key(&mut self, scratch: &mut Scratch) -> io::Result<bool> {
        if self.left() == 0 {
            return Ok(false);
        }
        self.fill(scratch, HEADER_SIZE)?;
        let header = self.buffer[self.read..].first_chunk().ok_or_else(damaged)?;
        let (body, key) = lengths(*header);
        if key > MAX_KEY_SIZE || body > MAX_BODY_SIZE {
            return Err(damaged());
        }
        self.header = *header;
        self.read += HEADER_SIZE;
        self.fill(scratch, key)?;
        self.key.clear();
        self.key.extend_from_slice(&self.buffer[self.read..self.read + key]);
        self.read += key;
        if self.left() < body as u64 {
            return Err(damaged());
        }
        self.body = body;
        Ok(true)
    }

    /// Appends the body of the record whose key was read to `records`.
    /// What of it the buffer does not hold is read from the blocks
    /// directly, so the buffer never grows for a large record.
    fn append_body(&mut self, scratch: &mut Scratch, records: &mut Vec<u8>) -> io::Result<()> {
        let buffered = (self.buffer.len() - self.read).min(self.body);
        records.extend_from_slice(&self.buffer[self.read..self.read + buffered]);
        self.read += buffered;
        let rest = self.body - buffered;
        if rest > 0 {
            let have = records.len();
            records.resize(have + rest, 0);
            RunReader::read_at(scratch, &self.blocks, self.given_back, &mut records[have..], self.at)?;
            self.at += rest as u64;
            self.release(scratch);
        }
        self.body = 0;
        Ok(())
    }

    /// Appends the record whose key was read to `records` as the run has
    /// it: its header, its key and its body.
    fn copy_record(&mut self, scratch: &mut Scratch, records: &mut Vec<u8>) -> io::Result<()> {
        records.extend_from_slice(&self.header);
        records.extend_from_slice(&self.key);
        self.append_body(scratch, records)
    }

    /// Gives the blocks back to `scratch` that were not given back yet.
    fn give_back(self, scratch: &mut Scratch) {
        for block in self.blocks {
            scratch.give_block(block);
        }
    }
}

/// The runs a merge reads at once, and which of them has the record that
/// goes out next.
#[derive(Debug, Default)]
struct RunMerge {
    /// The runs in the order of their records.
    readers: Vec<RunReader>,
    /// The runs that have a record, as a heap: the one whose next record
    /// goes out first is at the top.
    heap: Vec<usize>,
    /// How many of the runs were looked at for their first record. The
    /// heap is in order once all of them were.
    opened: usize,
}

impl RunMerge {
    /// A merge of the runs `runs`, each read as `limits` says.
    fn new(runs: Vec<Run>, limits: &SortLimits) -> RunMerge {
        let size = limits.buffer_size();
        RunMerge {
            readers: runs.into_iter().map(|run| RunReader::new(run, size)).collect(),
            heap: Vec::new(),
            opened: 0,
        }
    }

    /// Whether the next record of the run `one` goes out before that of
    /// the run `other`: its key is smaller, or it is the same and the run
    /// is the earlier one.
    fn before(&self, one: usize, other: usize) -> bool {
        let (key, other_key) = (&self.readers[one].key, &self.readers[other].key);
        key.cmp(other_key).then(one.cmp(&other)).is_lt()
    }

    /// Moves the run at `at` in the heap down to where it belongs.
    fn sift_down(&mut self, mut at: usize) {
        loop {
            let mut first = at;
            for child in [2 * at + 1, 2 * at + 2] {
                if child < self.heap.len() && self.before(self.heap[child], self.heap[first]) {
                    first = child;
                }
            }
            if first == at {
                break;
            }
            self.heap.swap(at, first);
            at = first;
        }
    }

    /// Looks at the first record of the runs that were not looked at yet,
    /// one run after the other until `left` is used up, and returns whether
    /// all of them were looked at now. `left` is how many bytes may still
    /// be read from the runs, and a run takes what its buffer holds of it.
    fn open(&mut self, scratch: &mut Scratch, left: &mut u64) -> io::Result<bool> {
        while self.opened < self.readers.len() {
            if *left == 0 {
                return Ok(false);
            }
            let reader = &mut self.readers[self.opened];
            if reader.next_key(scratch)? {
                self.heap.push(self.opened);
            }
            // Every run counts, also one without a record.
            *left = left.saturating_sub((reader.buffer.len() as u64).max(1));
            self.opened += 1;
            if self.opened == self.readers.len() {
                for at in (0..self.heap.len() / 2).rev() {
                    self.sift_down(at);
                }
            }
        }
        Ok(true)
    }

    /// The run whose next record goes out next, or nothing once all went
    /// out. The first record of every run was looked at.
    fn top(&self) -> Option<usize> {
        self.heap.first().copied()
    }

    /// Moves the run at the top of the heap on to its next record: the one
    /// it had went out.
    fn advance_top(&mut self, scratch: &mut Scratch) -> io::Result<()> {
        let Some(&run) = self.heap.first() else {
            return Ok(());
        };
        if !self.readers[run].next_key(scratch)? {
            self.heap.swap_remove(0);
        }
        self.sift_down(0);
        Ok(())
    }

    /// Gives the blocks of the runs back to `scratch` that were not given
    /// back yet.
    fn give_back(self, scratch: &mut Scratch) {
        for reader in self.readers {
            reader.give_back(scratch);
        }
    }
}

/// The records that were still in memory when a sort ended, in order.
#[derive(Debug, Default)]
struct InMemory {
    /// The records, one behind the other, and where each starts, in the
    /// order of their keys.
    records: Vec<u8>,
    starts: Vec<u32>,
    /// How many of them went out.
    next: usize,
}

impl InMemory {
    /// The key and the body of the record that goes out next, if all did
    /// not go out yet.
    fn record(&self) -> Option<(&[u8], &[u8])> {
        let start = self.starts.get(self.next)?;
        Some(record_at(&self.records, *start))
    }
}

/// Where the record came from that a merge handed out.
#[derive(Clone, Copy, Debug)]
enum Taken {
    /// From the run at the top of the heap.
    Run(usize),
    /// From the records in memory.
    Memory,
}

/// The records of a sort in the order of their keys, one at a time, see
/// the documentation of this module.
#[derive(Debug)]
pub(crate) struct Merge {
    /// The sort as it ended, until the run it was writing is written to its
    /// end and what it has in memory is sorted. A sort whose run cannot be
    /// written stays here as well, with the blocks of its runs.
    sorter: Option<Sorter>,
    limits: SortLimits,
    /// The passes over the runs, once the sort is wound up and until they
    /// are over.
    passes: Option<Passes>,
    /// The last merge: of the runs the passes left, which it has once they
    /// are over.
    last: RunMerge,
    /// The records that were still in memory when the sort ended. They
    /// came last, and the last merge takes them with the runs.
    memory: InMemory,
    /// Where the record came from that went out last. That one has to move
    /// on before the next record goes out.
    taken: Option<Taken>,
    /// The body of the record that went out last, if it came from a run.
    body: Vec<u8>,
    /// Whether a run could not be read or written. The merge fails from
    /// there on: it does not know any more where it is in that run.
    failed: bool,
}

impl Merge {
    /// Fails if the merge failed before.
    fn check(&self) -> io::Result<()> {
        if self.failed {
            return Err(io::Error::other("the sort failed before"));
        }
        Ok(())
    }

    /// Winds the sort up, which ended with a run half written and with
    /// records in memory, and returns whether that is done: the run is
    /// written to its end, as far as `left` allows, and then the records in
    /// memory are sorted, in one go. Without anything left nothing is done,
    /// also not the sorting.
    fn wind_up(&mut self, scratch: &mut Scratch, left: &mut u64) -> io::Result<bool> {
        let Some(sorter) = &mut self.sorter else {
            return Ok(true);
        };
        // The sort stays where it is until it is wound up, also where its
        // run can't be written: it has the blocks of the runs.
        if (sorter.run_writer.is_some() && !sorter.write_run(scratch, left)?) || *left == 0 {
            return Ok(false);
        }
        Sorter::sort(&sorter.records, &mut sorter.starts);
        self.passes = Some(Passes::new(mem::take(&mut sorter.runs), &self.limits));
        self.memory = InMemory {
            records: mem::take(&mut sorter.records),
            starts: mem::take(&mut sorter.starts),
            next: 0,
        };
        self.sorter = None;
        Ok(true)
    }

    /// Goes on with what is to do before the first record goes out until
    /// it is done or `left` is used up, and returns whether it is done.
    fn advance(&mut self, scratch: &mut Scratch, left: &mut u64) -> io::Result<bool> {
        if !self.wind_up(scratch, left)? {
            return Ok(false);
        }
        if let Some(passes) = &mut self.passes {
            let Some(runs) = passes.advance(scratch, &self.limits, left)? else {
                return Ok(false);
            };
            // The sort writes nothing to the scratch file from here on.
            if !runs.is_empty() {
                scratch.release_past();
            }
            self.last = RunMerge::new(runs, &self.limits);
            self.passes = None;
        }
        self.last.open(scratch, left)
    }

    /// Does a part of what is to do before the first record goes out, and
    /// returns whether it is done. First the sort is wound up: a run it
    /// was still writing is written to its end, and what it has in memory
    /// is sorted. Where the sort wrote more runs than a merge takes at
    /// once, passes merge them into fewer and longer ones, see the
    /// documentation of this module. Then the first record of every run
    /// that is left is looked at. The blocks the runs were read out of go
    /// back to `scratch` on the way, and the runs the passes make take
    /// theirs from there.
    ///
    /// `budget` is about how many bytes of records are written to the run
    /// and read from the runs for it now, each of which a pass writes
    /// again. The records in memory are sorted in one go, whatever the
    /// budget. A run whose buffer runs low on the way reads as much as the
    /// buffer holds on top of that, so a step of a merge of many runs reads
    /// up to a buffer of each more: the step is bounded, but not held to
    /// its budget. With any budget it gets further, and without one nothing
    /// is sorted, read or written.
    ///
    /// A caller that works in steps calls this until it returns true
    /// before it takes a record. [`Merge::next`] does all that is left of
    /// it at once. Once it failed it fails whenever it is asked again, and
    /// so does [`Merge::next`].
    pub(crate) fn prepare(&mut self, scratch: &mut Scratch, budget: u64) -> io::Result<bool> {
        self.check()?;
        let mut left = budget;
        let prepared = self.advance(scratch, &mut left);
        self.failed = prepared.is_err();
        prepared
    }

    /// Moves on to the next record and returns where it comes from, or
    /// nothing once all went out. The body of a record of a run is read
    /// into the merge.
    fn move_on(&mut self, scratch: &mut Scratch) -> io::Result<Option<Taken>> {
        while !self.prepare(scratch, u64::MAX)? {}
        match self.taken.take() {
            Some(Taken::Run(_)) => self.last.advance_top(scratch)?,
            Some(Taken::Memory) => self.memory.next += 1,
            None => {}
        }
        let taken = match (self.last.top(), self.memory.record()) {
            (None, None) => return Ok(None),
            (Some(run), None) => Taken::Run(run),
            (None, Some(_)) => Taken::Memory,
            // What was in memory at the end came after every run, so a
            // run goes first where the keys are the same.
            (Some(run), Some((key, _))) if self.last.readers[run].key.as_slice() <= key => Taken::Run(run),
            (Some(_), Some(_)) => Taken::Memory,
        };
        if let Taken::Run(run) = taken {
            self.body.clear();
            self.last.readers[run].append_body(scratch, &mut self.body)?;
        }
        self.taken = Some(taken);
        Ok(Some(taken))
    }

    /// The key and the body of the next record, or nothing once all went
    /// out. Once [`Merge::prepare`] is done it reads at most a buffer of
    /// one run and the body of one record from the scratch file, and gives
    /// the blocks it read to their ends back to `scratch`. Before that it
    /// does what is left of it first. Once it failed it fails whenever it
    /// is asked again.
    pub(crate) fn next(&mut self, scratch: &mut Scratch) -> io::Result<Option<(&[u8], &[u8])>> {
        self.check()?;
        let taken = match self.move_on(scratch) {
            Ok(Some(taken)) => taken,
            Ok(None) => return Ok(None),
            Err(e) => {
                self.failed = true;
                return Err(e);
            }
        };
        match taken {
            Taken::Run(run) => Ok(Some((&self.last.readers[run].key, &self.body))),
            Taken::Memory => Ok(self.memory.record()),
        }
    }

    /// Gives the merge up: every block it has goes back to `scratch`. The
    /// sort has the blocks of its runs until it is wound up, also where
    /// that failed, and the passes and the last merge have them from then
    /// on. A merge that is dropped keeps its blocks, and the scratch file
    /// what they hold.
    pub(crate) fn give_back(self, scratch: &mut Scratch) {
        if let Some(sorter) = self.sorter {
            sorter.give_back(scratch);
        }
        if let Some(passes) = self.passes {
            passes.give_back(scratch);
        }
        self.last.give_back(scratch);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::faults::{Call, Faults};
    use crate::sys::{OwnFiles, ScratchFile};
    use crate::testing::{OpenFile, TempDir, ST_BLOCKS_UNIT};
    use rustix::fs::SeekFrom;
    use rustix::io::Errno;
    use std::env;
    use std::fmt;
    use std::fs;
    use std::os::fd::AsFd;
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;
    use std::process::Command;
    use std::str::FromStr;
    use std::time::{Duration, Instant};

    /// The sizes of the blocks the tests take: smaller than most records,
    /// one that is no power of two, a block of most file systems, and the
    /// one of the builder.
    const BLOCK_SIZES: [u64; 4] = [64, 100, 4096, 1024 * 1024];

    /// Scratch space in the directory `dir`, with blocks of 1 MiB.
    fn scratch_in(dir: &Path) -> Scratch {
        Scratch::beside(ScratchFile::open_directory(dir).unwrap().into())
    }

    /// A file without a name in the directory `dir`, which tells what the
    /// file system there does. It is one of no scratch space, and is closed
    /// once it is dropped: one of a scratch space would stay open with it.
    fn probe_in(dir: &Path) -> ScratchFile {
        let directory = ScratchFile::open_directory(dir).unwrap();
        ScratchFile::create_in(directory.as_fd(), &mut OwnFiles::default()).unwrap()
    }

    /// Scratch space in a directory of its own, with blocks of `size`
    /// bytes.
    fn scratch(name: &str, size: u64) -> (TempDir, Scratch) {
        let tmp = TempDir::new(name);
        let scratch = scratch_in(&tmp.0).with_block_size(size);
        (tmp, scratch)
    }

    /// The limits of a sort that takes as much memory as the builder's, and
    /// merges `most` runs at once.
    fn limits(most: usize) -> SortLimits {
        SortLimits {
            memory: MEMORY_LIMIT,
            run_buffer_size: RUN_BUFFER_SIZE,
            write_buffer_size: WRITE_BUFFER_SIZE,
            runs: most,
        }
    }

    /// A sort that writes a run for every few records, and merges `runs` of
    /// them at once through buffers of the smallest size.
    fn small(memory: usize, runs: usize) -> Sorter {
        Sorter::with_limits(SortLimits {
            memory,
            run_buffer_size: 1,
            write_buffer_size: 64,
            runs,
        })
    }

    /// A number that is as good as random, from the number `seed`.
    fn mix(seed: u64) -> u64 {
        let mut x = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^ (x >> 31)
    }

    /// Numbers that are as good as random, from the seed it is made with.
    struct Random(u64);

    impl Random {
        /// The next number, below `bound`, which is not 0.
        fn below(&mut self, bound: u64) -> u64 {
            self.0 = mix(self.0);
            self.0 % bound
        }
    }

    /// Checks that every block is back in `scratch` and that its file is
    /// empty.
    fn nothing_left(scratch: &Scratch) {
        assert_eq!(scratch.blocks_in_use(), 0);
        if let Some(file) = scratch.blocks_file() {
            assert_eq!(file.metadata().unwrap().len(), 0);
        }
    }

    /// Everything a merge hands out, each key with its body. Then the merge
    /// is given up, and nothing is left in `scratch`: every block is back,
    /// and its file is empty.
    fn drain(mut merge: Merge, scratch: &mut Scratch) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut all = Vec::new();
        while let Some((key, body)) = merge.next(scratch).unwrap() {
            all.push((key.to_vec(), body.to_vec()));
        }
        assert!(merge.next(scratch).unwrap().is_none());
        merge.give_back(scratch);
        nothing_left(scratch);
        all
    }

    /// Records go out in the order of their keys, and those with the same
    /// key in the order they came, whether they all fit into memory, take
    /// a few runs or take so many that passes merge them first, a few at a
    /// time or two at a time, whatever sizes the records have, and with
    /// blocks smaller than most records as with those of the builder. So
    /// the same records go out the same however they were kept.
    #[test]
    fn sorts() {
        for size in [64, 1024 * 1024] {
            let (tmp, mut scratch) = scratch("sort-sorts", size);
            for (memory, count, most, runs, passes) in [
                (usize::MAX, 3000, MOST_RUNS, false, false),
                (4096, 3000, MOST_RUNS, true, false),
                (4096, 3000, 5, true, true),
                (4096, 3000, 2, true, true),
                (1, 300, MOST_RUNS, true, false),
                (1, 300, 298, true, true),
                (1, 300, 17, true, true),
                (1, 300, 3, true, true),
                (1, 300, 2, true, true),
                (1, 300, 0, true, true),
                (100_000, 3000, 2, true, true),
            ] {
                let mut sorter = small(memory, most);
                let mut expected = Vec::new();
                for index in 0..count {
                    // Few keys, so that many records have the same one, and a
                    // body that says in which order they came.
                    let random = mix(index);
                    let key = format!("{:03}", random % 97).into_bytes();
                    let key = &key[..(random % 4) as usize];
                    let mut body = index.to_le_bytes().to_vec();
                    body.resize(8 + (random >> 8) as usize % 300, 0xab);
                    if index % 1000 == 999 {
                        body.resize(200_000, 0xcd);
                    }
                    sorter.push(&mut scratch, key, &body).unwrap();
                    expected.push((key.to_vec(), body));
                }
                assert_eq!(!sorter.runs.is_empty(), runs, "{}", memory);
                assert_eq!(scratch.blocks_in_use() > 0, runs);
                assert_eq!(sorter.runs.len() > most.max(FEWEST_RUNS), passes, "{} {}", memory, most);
                // A stable sort is what this comes to.
                expected.sort_by(|one, other| one.0.cmp(&other.0));
                let sorted = drain(sorter.finish(), &mut scratch);
                assert_eq!(sorted.len(), expected.len());
                assert!(sorted == expected, "{} {} {}", size, memory, most);
            }
            // Nothing has a name in the directory of the scratch file.
            assert_eq!(fs::read_dir(&tmp.0).unwrap().count(), 0);
        }
    }

    /// A sort without records hands out nothing, and one record comes back
    /// as it went in, also the largest one and one without a key or a
    /// body. A key or a body that is too long is refused.
    #[test]
    fn records() {
        let (_tmp, mut scratch) = scratch("sort-records", 4096);
        assert!(drain(Sorter::new().finish(), &mut scratch).is_empty());
        assert!(drain(small(1, MOST_RUNS).finish(), &mut scratch).is_empty());
        let largest = (vec![b'k'; MAX_KEY_SIZE], vec![b'b'; MAX_BODY_SIZE]);
        let records = [
            (Vec::new(), Vec::new()),
            (b"key".to_vec(), Vec::new()),
            (Vec::new(), b"body".to_vec()),
            largest,
        ];
        for memory in [usize::MAX, 1] {
            for (key, body) in &records {
                // Four records: with as little memory that is three runs
                // and a record in memory, and with two runs in a merge a
                // pass that merges two of them.
                for most in [MOST_RUNS, FEWEST_RUNS] {
                    let mut sorter = small(memory, most);
                    for _ in 0..4 {
                        sorter.push(&mut scratch, key, body).unwrap();
                    }
                    assert_eq!(sorter.runs.len(), if memory == 1 { 3 } else { 0 });
                    let sorted = drain(sorter.finish(), &mut scratch);
                    assert!(sorted == vec![(key.clone(), body.clone()); 4]);
                }
            }
        }
        let mut sorter = Sorter::new();
        let too_long = sorter.push(&mut scratch, &vec![0; MAX_KEY_SIZE + 1], b"").unwrap_err();
        assert_eq!(too_long.kind(), io::ErrorKind::InvalidInput);
        let too_long = sorter.push(&mut scratch, b"", &vec![0; MAX_BODY_SIZE + 1]).unwrap_err();
        assert_eq!(too_long.kind(), io::ErrorKind::InvalidInput);
        assert!(drain(sorter.finish(), &mut scratch).is_empty());
    }

    /// The records in memory take what they need up to their limit and
    /// what the one record takes that goes over it, and give that back
    /// once they are written. A sort that fits never takes a block, and so
    /// never makes a scratch file.
    #[test]
    fn memory() {
        let (tmp, mut scratch) = scratch("sort-memory", 1024 * 1024);
        let limit = 1024 * 1024;
        let mut sorter = Sorter::with_limits(SortLimits {
            memory: limit,
            ..limits(MOST_RUNS)
        });
        let mut most = 0;
        for index in 0u64..40_000 {
            sorter.push(&mut scratch, &index.to_be_bytes(), &[0; 100]).unwrap();
            assert!(sorter.records.len() + size_of_val(&sorter.starts[..]) < limit + 200);
            most = most.max(sorter.records.capacity());
        }
        assert!(most <= limit + 200, "{}", most);
        assert!(sorter.runs.len() >= 4, "{:?}", sorter.runs);
        // A record of several megabytes goes over the limit alone, and the
        // next push writes it out.
        sorter.push(&mut scratch, b"large", &vec![0; MAX_BODY_SIZE]).unwrap();
        assert!(sorter.records.capacity() > MAX_BODY_SIZE);
        sorter.push(&mut scratch, b"small", b"").unwrap();
        assert!(sorter.records.capacity() <= limit, "{}", sorter.records.capacity());
        assert_eq!(drain(sorter.finish(), &mut scratch).len(), 40_002);
        let mut fits = scratch_in(&tmp.0);
        let mut sorter = Sorter::new();
        for index in 0u64..1000 {
            sorter.push(&mut fits, &index.to_be_bytes(), &[0; 100]).unwrap();
        }
        assert!(fits.blocks_file().is_none() && sorter.runs.is_empty());
        assert_eq!(sorter.records.capacity(), 128 * 1024);
    }

    /// The merges of the passes over `count` runs where a merge takes
    /// `most` runs at once: how many runs each takes, pass by pass. Each of
    /// the runs it is tried with is a block of its own and one byte long,
    /// so that what a merge makes of them shows which ones it took.
    fn merges(count: usize, most: usize) -> Vec<Vec<usize>> {
        let runs = (0..count as u64).map(|number| Run {
            blocks: vec![Block::numbered(number)],
            len: 1,
        });
        let mut passes = Passes::new(runs.collect(), &limits(most));
        let mut sizes: Vec<Vec<usize>> = Vec::new();
        let numbers = |run: &Run| -> Vec<u64> { run.blocks.iter().map(Block::number).collect() };
        loop {
            let begins = passes.count() == passes.target;
            let Some(merged) = passes.next_merge() else {
                break;
            };
            if begins {
                sizes.push(Vec::new());
            }
            sizes.last_mut().unwrap().push(merged.len());
            let merged: Vec<Run> = passes.runs[merged].iter_mut().map(mem::take).collect();
            // The runs of a merge follow each other.
            assert!(merged
                .windows(2)
                .all(|pair| numbers(&pair[0]).last().unwrap() + 1 == numbers(&pair[1])[0]));
            let len = merged.iter().map(|run| run.len).sum();
            let blocks = merged.into_iter().flat_map(|run| run.blocks).collect();
            passes.put(Run { blocks, len });
        }
        // The runs that are left are all the runs in their order, and few
        // enough for one merge: a full one where there were more.
        let left = passes.runs;
        assert!(left.iter().flat_map(numbers).eq(0..count as u64));
        assert!(left.iter().all(|run| run.len == run.blocks.len() as u64));
        assert_eq!(left.len(), count.min(most.max(FEWEST_RUNS)), "{} {}", count, most);
        sizes
    }

    /// How many bytes the passes over runs of the lengths `lengths` write,
    /// where a merge takes `most` runs at once: each pass writes the runs
    /// its merges take once more.
    fn planned(lengths: &[u64], most: usize) -> u64 {
        let runs = lengths.iter().map(|&len| Run {
            blocks: Vec::new(),
            len,
        });
        let mut passes = Passes::new(runs.collect(), &limits(most));
        let mut written = 0;
        while let Some(merged) = passes.next_merge() {
            let len = passes.runs[merged].iter().map(|run| run.len).sum();
            passes.put(Run {
                blocks: Vec::new(),
                len,
            });
            written += len;
        }
        written
    }

    /// A pass merges just enough runs for the merges after it to be full
    /// ones: a smaller merge first, then full ones. Runs that are few
    /// enough for one merge get no pass. Runs that are too many for a pass
    /// of full merges to leave few enough get another pass before it.
    #[test]
    fn passes() {
        assert_eq!(MOST_RUNS, 512);
        for few in [0, 1, 2, 511, 512] {
            assert!(merges(few, MOST_RUNS).is_empty(), "{}", few);
        }
        assert_eq!(merges(513, MOST_RUNS), [[2]]);
        assert_eq!(merges(600, MOST_RUNS), [[89]]);
        assert_eq!(merges(1023, MOST_RUNS), [[512]]);
        assert_eq!(merges(1024, MOST_RUNS), [[2, 512]]);
        let ten_thousand = merges(10_000, MOST_RUNS);
        assert_eq!(ten_thousand.len(), 1);
        assert_eq!((ten_thousand[0][0], &ten_thousand[0][1..]), (291, &[512; 18][..]));
        // As many runs as a pass of full merges takes, and one more.
        assert_eq!(merges(512 * 512, MOST_RUNS), [vec![512; 512]]);
        let another = merges(512 * 512 + 1, MOST_RUNS);
        assert_eq!(another, [vec![2], vec![512; 512]]);
        // Two runs at a time.
        assert_eq!(merges(11, 2), [vec![2; 3], vec![2; 4], vec![2; 2]]);
        assert_eq!(merges(3, 2), [[2]]);
        // A merge never takes fewer than two runs, whatever it is told.
        assert_eq!(merges(5, 0), merges(5, 2));
        for most in 2..=9 {
            for count in 0..=1000 {
                let sizes = merges(count, most);
                for (pass, sizes) in sizes.iter().enumerate() {
                    // Only the first merge of the first pass is smaller.
                    let full = sizes.iter().skip(usize::from(pass == 0));
                    assert!(full.clone().all(|&size| size == most), "{} {} {:?}", count, most, sizes);
                    assert!(
                        (FEWEST_RUNS..=most).contains(&sizes[0]),
                        "{} {} {:?}",
                        count,
                        most,
                        sizes
                    );
                }
                // A pass before the last one leaves a power of what a
                // merge takes: the next pass takes all of them.
                let mut runs = count;
                for (pass, sizes) in sizes.iter().enumerate() {
                    let merged: usize = sizes.iter().sum();
                    if pass > 0 {
                        assert_eq!(merged, runs, "{} {}", count, most);
                    }
                    runs -= merged - sizes.len();
                }
            }
        }
        // What the passes write: a pass of one merge of two, and passes
        // that write every run, twice and three times.
        assert_eq!(planned(&[5; 513], MOST_RUNS), 10);
        assert_eq!(planned(&[7, 1, 2, 3], 2), 7 + 1 + 2 + 3);
        assert_eq!(planned(&[1; 8], 2), 8 + 8);
        assert_eq!(planned(&[1; 9], 2), 2 + 9 + 9);
    }

    /// The passes are done a part at a time, with as much reading and
    /// writing as the budget of each step allows, and nothing is read or
    /// written without a budget. No merge takes more runs than it may, and
    /// each run is read through a buffer of the one size, however many
    /// runs there are. What a pass makes goes into blocks its runs gave
    /// back, so the scratch file grows by no more than a block for each run
    /// of a merge and one for the run it makes, with blocks smaller than a
    /// record as with larger ones.
    #[test]
    fn merges_in_steps() {
        /// How many bytes a record of this test takes in a run.
        const RECORD: u64 = (HEADER_SIZE + size_of::<u64>() + BODY) as u64;
        const BODY: usize = 40;
        let size = HEADER_SIZE + MAX_KEY_SIZE;
        for (most, budget, block) in [
            (2, 1, 64),
            (3, 100, 100),
            (4, 10_000, 4096),
            (7, 1_000_000, 64),
            (2, u64::MAX, 1024 * 1024),
        ] {
            let (_tmp, mut scratch) = scratch("sort-passes", block);
            let mut sorter = small(2000, most);
            let mut expected = Vec::new();
            for index in 0u64..2000 {
                // Few keys, so that many records have the same one.
                let key = (mix(index) % 500).to_be_bytes();
                sorter.push(&mut scratch, &key, &[index as u8; BODY]).unwrap();
                expected.push((key.to_vec(), vec![index as u8; BODY]));
            }
            expected.sort_by(|one, other| one.0.cmp(&other.0));
            let lengths: Vec<u64> = sorter.runs.iter().map(|run| run.len).collect();
            let (runs, written) = (lengths.len(), lengths.iter().sum::<u64>());
            // More runs than a pass of full merges takes, also for the
            // widest merge: two passes at least.
            assert!(runs > 7 * 7, "{}", runs);
            let again = planned(&lengths, most);
            let blocks = scratch.block_count();
            assert_eq!(scratch.blocks_in_use(), blocks);
            let mut merge = sorter.finish();
            // What the pass that is under way wrote: the runs it made, and
            // what it wrote of the one it makes. The runs a pass finds are
            // fewer than those the one before it found, which tells them
            // apart.
            let made = |merge: &Merge| {
                let passes = merge.passes.as_ref()?;
                let done: u64 = passes.runs[..passes.made].iter().map(|run| run.len).sum();
                let under_way = passes.merge.as_ref().map_or(0, |under_way| under_way.made.len);
                Some((passes.runs.len(), done + under_way))
            };
            // Without a budget the sort is not even wound up.
            assert!(!merge.prepare(&mut scratch, 0).unwrap());
            assert!(merge.sorter.is_some() && made(&merge).is_none());
            let (mut steps, mut last) = (0u64, None);
            while !merge.prepare(&mut scratch, budget).unwrap() {
                steps += 1;
                assert!(!merge.prepare(&mut scratch, 0).unwrap());
                let Some(passes) = &merge.passes else {
                    continue;
                };
                // Within a pass, a step writes what its budget allows, and
                // less than one record more.
                let now = made(&merge).unwrap();
                if let Some((_, before)) = last.filter(|&(pass, _)| pass == now.0) {
                    assert!(
                        now.1 >= before && now.1 - before < budget.saturating_add(RECORD),
                        "{} {}",
                        budget,
                        now.1 - before
                    );
                }
                last = Some(now);
                if let Some(under_way) = &passes.merge {
                    let readers = &under_way.runs.readers;
                    assert!((FEWEST_RUNS..=most).contains(&readers.len()), "{}", readers.len());
                    assert!(readers.iter().all(|reader| reader.buffer.capacity() <= size));
                }
                assert!(
                    scratch.block_count() <= blocks + most as u64 + 1,
                    "{} blocks, {} before",
                    scratch.block_count(),
                    blocks
                );
            }
            // The passes are over, and left a full merge of every record.
            assert!(merge.passes.is_none());
            assert_eq!(merge.last.readers.len(), most);
            let left: u64 = merge.last.readers.iter().map(|reader| reader.len).sum();
            assert_eq!(left, written);
            assert!(again >= written);
            assert!(scratch.block_count() <= blocks + most as u64 + 1);
            // The smallest budget looks at one run or moves one record in
            // a step, and the largest does it all in one.
            match budget {
                1 => assert!(steps > again / RECORD, "{}", steps),
                u64::MAX => assert_eq!(steps, 0),
                _ => assert!(steps >= again / (budget + RECORD), "{} {}", budget, steps),
            }
            let (mut sorted, mut most_buffer) = (Vec::new(), 0);
            while let Some((key, body)) = merge.next(&mut scratch).unwrap() {
                sorted.push((key.to_vec(), body.to_vec()));
                let buffers = merge.last.readers.iter().map(|reader| reader.buffer.capacity());
                most_buffer = most_buffer.max(buffers.max().unwrap());
            }
            assert_eq!(most_buffer, size);
            assert!(sorted == expected, "{}", most);
            merge.give_back(&mut scratch);
            nothing_left(&scratch);
        }
    }

    /// Every run is merged through a buffer of the size the limits say,
    /// whether the runs are few or so many that passes merge them, and a
    /// merge never has more of them than it may. So the buffers of a merge
    /// together take no more than that many buffers.
    #[test]
    fn buffers_of_the_runs() {
        let (_tmp, mut scratch) = scratch("sort-buffers", 1024 * 1024);
        for (memory, most, passes) in [(1024 * 1024, 16, false), (256 * 1024, 8, true), (16 * 1024, 4, true)] {
            let mut sorter = Sorter::with_limits(SortLimits { memory, ..limits(most) });
            for index in 0u64..3000 {
                sorter
                    .push(&mut scratch, &mix(index).to_be_bytes(), &[0; 1000])
                    .unwrap();
            }
            let runs = sorter.runs.len();
            assert_eq!(runs > most, passes, "{} {}", memory, runs);
            let mut merge = sorter.finish();
            // How many bytes the buffers of a merge take together. None is
            // larger than a buffer may be, and a run that is shorter than
            // that has a smaller one.
            let buffers = |readers: &[RunReader]| {
                assert!(readers.len() <= most, "{} {}", memory, readers.len());
                let sizes = readers.iter().map(|reader| reader.buffer.capacity());
                assert!(sizes.clone().all(|size| size <= RUN_BUFFER_SIZE), "{}", memory);
                sizes.sum::<usize>()
            };
            let mut largest = 0;
            while !merge.prepare(&mut scratch, 100_000).unwrap() {
                let under_way = merge.passes.as_ref().and_then(|passes| passes.merge.as_ref());
                largest = largest.max(under_way.map_or(0, |under_way| buffers(&under_way.runs.readers)));
                // The last merge has no run before the passes are over.
                assert!(merge.passes.is_none() || merge.last.readers.is_empty());
            }
            assert_eq!(largest > 0, passes);
            assert_eq!(merge.last.readers.len(), runs.min(most));
            let (mut last, mut count) = (Vec::new(), 0);
            while let Some((key, _)) = merge.next(&mut scratch).unwrap() {
                assert!(last.as_slice() < key);
                (last, count) = (key.to_vec(), count + 1);
                largest = largest.max(buffers(&merge.last.readers));
            }
            assert_eq!(count, 3000);
            assert_eq!(largest, runs.min(most) * RUN_BUFFER_SIZE, "{}", memory);
            merge.give_back(&mut scratch);
            nothing_left(&scratch);
        }
    }

    /// Checks that the run `sorter` writes, where it writes one, has the
    /// bytes of the records it wrote of it, in as many blocks as they take
    /// at least: a run that cannot be written leaves the sort as it was.
    fn check_run_writer(sorter: &Sorter, scratch: &Scratch) {
        let Some(run_writer) = &sorter.run_writer else {
            return;
        };
        let written: usize = sorter.starts[..run_writer.written]
            .iter()
            .map(|&start| {
                let (key, body) = record_at(&sorter.records, start);
                HEADER_SIZE + key.len() + body.len()
            })
            .sum();
        assert_eq!(run_writer.run.len, written as u64);
        assert!(run_writer.run.blocks.len() as u64 >= run_writer.run.len.div_ceil(scratch.block_size()));
    }

    /// A run that cannot be written fails the step and loses nothing: the
    /// records of the write that failed are written when the run is
    /// written on, and all of them go out in the end. Here the first write
    /// of every step of a run fails once, also where the run just took a
    /// block for it.
    #[test]
    fn failed_writes_of_a_run() {
        let (_tmp, mut scratch) = scratch("sort-failed-write", 100);
        let mut sorter = small(4000, MOST_RUNS);
        let (mut expected, mut failed) = (Vec::new(), 0);
        for index in 0u64..1500 {
            loop {
                if sorter.run_writer.is_some() {
                    let faults = Faults::new();
                    faults.fail(Call::Write, 1, Errno::NOSPC);
                    let written = sorter.run_writer.as_ref().map(|run_writer| run_writer.written);
                    let e = sorter.make_room(&mut scratch, 100).unwrap_err();
                    assert_eq!(e.raw_os_error(), Some(libc::ENOSPC));
                    assert_eq!(sorter.run_writer.as_ref().map(|run_writer| run_writer.written), written);
                    check_run_writer(&sorter, &scratch);
                    failed += 1;
                }
                if sorter.make_room(&mut scratch, 100).unwrap() {
                    break;
                }
            }
            let key = (mix(index) % 400).to_be_bytes();
            sorter.push(&mut scratch, &key, &index.to_le_bytes()).unwrap();
            expected.push((key.to_vec(), index.to_le_bytes().to_vec()));
        }
        assert!(
            failed > 100 && sorter.runs.len() > 3,
            "{} {}",
            failed,
            sorter.runs.len()
        );
        expected.sort_by(|one, other| one.0.cmp(&other.0));
        assert!(drain(sorter.finish(), &mut scratch) == expected);
    }

    /// A merge keeps the sort where the rest of a run that was half
    /// written cannot be written, and the blocks of its runs with it: the
    /// merge fails from there on, and once it is given up every block is
    /// back, which empties the file. So it is with a merge that was wound
    /// up, which has the blocks itself.
    #[test]
    fn failed_wind_ups() {
        let (tmp, mut scratch) = scratch("sort-failed-wind-up", 64);
        let mut sorter = small(2000, MOST_RUNS);
        // Until a run is begun, of which this budget writes one record.
        while sorter.make_room(&mut scratch, 1).unwrap() {
            sorter.push(&mut scratch, b"key", b"").unwrap();
        }
        let mut merge = sorter.finish();
        let faults = Faults::new();
        faults.fail(Call::Write, 1, Errno::IO);
        assert_eq!(
            merge.prepare(&mut scratch, u64::MAX).unwrap_err().raw_os_error(),
            Some(libc::EIO)
        );
        drop(faults);
        assert!(merge.sorter.as_ref().is_some_and(|sorter| sorter.run_writer.is_some()));
        assert_eq!(
            merge.prepare(&mut scratch, u64::MAX).unwrap_err().kind(),
            io::ErrorKind::Other
        );
        let files = OpenFile::made_in(&tmp.0);
        assert!(files.len() == 1 && files[0].size > 0, "{:?}", files);
        merge.give_back(&mut scratch);
        nothing_left(&scratch);
        let files = OpenFile::made_in(&tmp.0);
        assert!(files.len() == 1 && files[0].size == 0, "{:?}", files);
        // The next sort takes blocks of the same file, and its merge has
        // them once it is wound up. Its run is longer than the buffer it is
        // read through.
        let mut sorter = small(20_000, MOST_RUNS);
        while sorter.runs.is_empty() {
            sorter.push(&mut scratch, b"key", b"").unwrap();
        }
        let mut merge = sorter.finish();
        assert!(merge.prepare(&mut scratch, u64::MAX).unwrap() && merge.sorter.is_none());
        assert!(scratch.blocks_in_use() > 0);
        let open = OpenFile::made_in(&tmp.0);
        assert!(open.len() == 1 && open[0].inode == files[0].inode && open[0].size > 0);
        merge.give_back(&mut scratch);
        nothing_left(&scratch);
    }

    /// A run is written a part at a time, with as much writing as the
    /// budget of each step allows, and nothing is written without a
    /// budget. A record is taken whatever is left to write before.
    #[test]
    fn writes_runs_in_steps() {
        let (_tmp, mut scratch) = scratch("sort-steps", 100);
        for budget in [1, 100, 10_000] {
            let mut sorter = small(20_000, MOST_RUNS);
            let mut expected = Vec::new();
            let (mut steps, mut most) = (0, 0);
            for index in 0u64..2000 {
                let mut now = 0;
                while !sorter.make_room(&mut scratch, budget).unwrap() {
                    assert!(!sorter.make_room(&mut scratch, 0).unwrap());
                    now += 1;
                }
                (steps, most) = (steps + now, most.max(now));
                let key = mix(index).to_be_bytes();
                sorter.push(&mut scratch, &key, &[index as u8; 40]).unwrap();
                expected.push((key.to_vec(), vec![index as u8; 40]));
            }
            // A run of about 20000 bytes takes a step for every record
            // with the smallest budget, and two steps with the largest.
            assert!(most >= 20_000 / budget.max(64) / 2, "{} {}", budget, most);
            assert!(steps >= most * 3, "{} {} {}", budget, steps, most);
            expected.sort();
            assert!(drain(sorter.finish(), &mut scratch) == expected);
        }
        // Without a budget a run is not begun either: nothing is sorted,
        // and no block is taken.
        let mut sorter = small(2000, MOST_RUNS);
        while !sorter.is_full() {
            sorter.push(&mut scratch, b"key", b"").unwrap();
        }
        assert!(!sorter.make_room(&mut scratch, 0).unwrap());
        assert!(sorter.run_writer.is_none() && scratch.blocks_in_use() == 0);
        assert!(!sorter.make_room(&mut scratch, 1).unwrap());
        let run_writer = sorter.run_writer.as_ref().unwrap();
        assert_eq!((run_writer.run.blocks.len(), scratch.blocks_in_use()), (1, 1));
        sorter.finish().give_back(&mut scratch);
        let mut sorter = small(2000, MOST_RUNS);
        for index in 0u64..2000 {
            let _ = sorter.make_room(&mut scratch, 1).unwrap();
            sorter.push(&mut scratch, &mix(index).to_be_bytes(), b"").unwrap();
        }
        // The sort ends with a run half written. Ending it does nothing:
        // the merge writes the run to its end, a part in each step, and
        // sorts what is in memory once it is written, and nothing without
        // a budget.
        while sorter.make_room(&mut scratch, 1).unwrap() {
            sorter.push(&mut scratch, b"more", b"").unwrap();
        }
        assert!(sorter.run_writer.is_some());
        let written = |merge: &Merge| {
            let run_writer = merge.sorter.as_ref()?.run_writer.as_ref()?;
            Some(run_writer.written)
        };
        let mut merge = sorter.finish();
        let (begun, mut steps) = (written(&merge).unwrap(), 0);
        assert!(!merge.prepare(&mut scratch, 0).unwrap());
        assert_eq!(written(&merge), Some(begun));
        while let Some(before) = written(&merge) {
            let _ = merge.prepare(&mut scratch, 1).unwrap();
            assert!(written(&merge).is_none_or(|now| now == before + 1));
            steps += 1;
        }
        assert!(steps > 1, "{}", steps);
        // The step that wrote the last of the run has no budget left, and
        // the next one that has winds the sort up.
        assert!(merge.sorter.is_some() && merge.passes.is_none());
        assert!(!merge.prepare(&mut scratch, 0).unwrap());
        assert!(merge.sorter.is_some());
        let _ = merge.prepare(&mut scratch, 1).unwrap();
        assert!(merge.sorter.is_none());
        let sorted = drain(merge, &mut scratch);
        assert!(sorted.len() > 2000 && sorted.is_sorted());
    }

    /// Whether the block `number` of `size` bytes of the file of `scratch`
    /// holds nothing but zeroes, as a hole does. What of it is past the end
    /// of the file is none of it.
    fn is_hole(scratch: &Scratch, number: u64, size: u64) -> bool {
        let file = scratch.blocks_file().unwrap();
        let there = file.metadata().unwrap().len().saturating_sub(number * size).min(size);
        let mut data = vec![0xff; usize::try_from(there).unwrap()];
        file.read_exact_at(&mut data, number * size).unwrap();
        data.iter().all(|&byte| byte == 0)
    }

    /// Checks the blocks of `scratch`, of `size` bytes, while the readers
    /// `readers` merge runs: each of them gave back every block it read to
    /// its end and has the others, and those hold what was written to them.
    /// A block that was given back and not handed out since is a hole where
    /// `punched`, and holds what it held otherwise.
    fn check_blocks(scratch: &Scratch, size: u64, readers: &[RunReader], punched: bool) {
        for reader in readers {
            let read = if reader.at == reader.len {
                reader.len.div_ceil(size)
            } else {
                reader.at / size
            };
            assert_eq!(reader.given_back, read, "read up to {} of {}", reader.at, reader.len);
            assert!(reader
                .blocks
                .iter()
                .all(|block| !is_hole(scratch, block.number(), size)));
        }
        for &number in scratch.given_back_blocks() {
            assert_eq!(is_hole(scratch, number, size), punched, "{}", number);
        }
    }

    /// Sorts records in the directory `dir` whose runs take several blocks
    /// of the scratch file each, blocks of the size of a block of its file
    /// system: ten runs, of which a pass merges four and four, and a last
    /// merge of what they made and of the two runs that are left. It checks
    /// the blocks all along: a merge gives back every block it has read to
    /// its end and keeps the others, a pass writes into blocks that were
    /// given back before the file grows, so that it grows by no more than a
    /// block for each run of a merge and one for the run it makes, and once
    /// every record went out every block is back and the file is empty.
    /// With `punched` the file system can punch holes, and a block that was
    /// given back and not handed out since is one. Without it the first
    /// hole that cannot be punched is the last one tried, and the records
    /// go out all the same.
    fn merge_with_holes(dir: &Path, punched: bool) {
        const COUNT: usize = 10;
        const MOST: usize = 4;
        let size = probe_in(dir).block_size().unwrap();
        let mut scratch = scratch_in(dir).with_block_size(size);
        // A record takes a quarter of a block and a run six blocks and a
        // bit, so that the records start and end anywhere in a block.
        let body = usize::try_from(size / 4).unwrap();
        if body > MAX_BODY_SIZE {
            eprintln!("skipping: blocks of {} bytes are too large for a record", size);
            return;
        }
        let mut sorter = Sorter::with_limits(SortLimits {
            memory: 6 * usize::try_from(size).unwrap(),
            run_buffer_size: 1,
            write_buffer_size: 1,
            runs: MOST,
        });
        // No record has a block of zeroes. A few records stay in memory.
        let mut count = 0u64;
        while sorter.runs.len() < COUNT || sorter.starts.len() < MOST {
            sorter
                .push(&mut scratch, &mix(count).to_be_bytes(), &vec![count as u8 | 1; body])
                .unwrap();
            count += 1;
        }
        assert_eq!(sorter.runs.len(), COUNT);
        let blocks = scratch.block_count();
        assert!(blocks > 6 * COUNT as u64 && scratch.given_back_blocks().is_empty());
        let mut merge = sorter.finish();
        while !merge.prepare(&mut scratch, size).unwrap() {
            let under_way = merge.passes.as_ref().and_then(|passes| passes.merge.as_ref());
            let readers = under_way.map_or(&merge.last.readers[..], |under_way| &under_way.runs.readers);
            check_blocks(&scratch, size, readers, punched);
            assert!(scratch.block_count() <= blocks + MOST as u64 + 1);
        }
        // The pass read eight runs to their ends, and the last merge looked
        // at the two runs it made and at the two it left.
        assert_eq!(merge.last.readers.len(), MOST);
        check_blocks(&scratch, size, &merge.last.readers, punched);
        assert_eq!(scratch.punches(), punched);
        let mut last_key = Vec::new();
        let mut merged = 0;
        while let Some((key, record)) = merge.next(&mut scratch).unwrap() {
            assert!(last_key.as_slice() < key && record.len() == body);
            last_key = key.to_vec();
            merged += 1;
            if merged % 7 == 0 && scratch.blocks_in_use() > 0 {
                check_blocks(&scratch, size, &merge.last.readers, punched);
            }
        }
        assert_eq!(merged, count);
        assert!(scratch.block_count() <= blocks + MOST as u64 + 1);
        // Every run was read to its end now, also those the pass made, and
        // every block is back.
        nothing_left(&scratch);
        merge.give_back(&mut scratch);
        nothing_left(&scratch);
    }

    /// What a merge has read of a run it gives back as it goes: a block it
    /// has read to its end is a hole in the scratch file until a pass
    /// writes into it again, in a pass and in the last merge, and the
    /// blocks it has not read to their ends are there. Where the temporary
    /// directory cannot punch holes, the same is tried without them: the
    /// passes write into the blocks that were given back all the same, and
    /// the file is empty once every record went out. The tests on FAT run
    /// this test with the temporary directory there.
    #[test]
    fn gives_room_back() {
        let tmp = TempDir::new("sort-holes");
        let probe = probe_in(&tmp.0);
        let block = probe.block_size().unwrap();
        probe.write_all_at(&[1], block).unwrap();
        let punched = probe.punch_hole(0, block).is_ok();
        drop(probe);
        if !punched {
            eprintln!("skipping the holes: the temporary directory cannot punch them");
        }
        merge_with_holes(&tmp.0, punched);
    }

    /// The variable that names a directory of a file system that cannot
    /// punch holes, in which the test binary runs
    /// [`keeps_room_without_holes`] again.
    const NO_HOLES_DIR: &str = "UAPI16_TEST_SORT_NO_HOLES_DIR";

    /// A block that no hole can be punched into keeps its room until a
    /// pass writes into it again or every block is back, and the sort goes
    /// on as it does with holes: the first hole that fails is the last one
    /// it tries. The test binary runs this test again with its directory on
    /// a ramfs, which cannot punch holes, and it is skipped where that
    /// cannot be mounted.
    #[test]
    fn keeps_room_without_holes() {
        let Some(dir) = env::var_os(NO_HOLES_DIR) else {
            let tmp = TempDir::new("sort-no-holes");
            tmp.rerun_on("ramfs", None, "sort::tests::keeps_room_without_holes", NO_HOLES_DIR);
            return;
        };
        merge_with_holes(Path::new(&dir), false);
    }

    /// The variable that names the directory in which the test binary runs
    /// [`gives_back_the_room_past_the_end`] again.
    const PAST_THE_END_DIR: &str = "UAPI16_TEST_SORT_PAST_THE_END_DIR";

    /// Once the passes are over nothing is written to the scratch file any
    /// more, and the room the file system took past its end for what it
    /// expected to be written there is given back before the last merge
    /// begins. The test takes such room itself, 4 MiB with fallocate() and
    /// FALLOC_FL_KEEP_SIZE, far past what the runs and the passes take, and
    /// takes it again once the last merge begins, which takes room again
    /// only where it was given back. It runs again in a process of its own,
    /// in which the scratch file is the one file without a name, and it is
    /// skipped where the file system can't take room past the end of a
    /// file, can't punch holes, or leaves a hole past the end of a file
    /// alone, as ext4 does.
    #[test]
    fn gives_back_the_room_past_the_end() {
        let Some(dir) = env::var_os(PAST_THE_END_DIR) else {
            let tmp = TempDir::new("sort-past-the-end");
            let output = Command::new(env::current_exe().unwrap())
                .args([
                    "--exact",
                    "sort::tests::gives_back_the_room_past_the_end",
                    "--nocapture",
                ])
                .env(PAST_THE_END_DIR, &tmp.0)
                .output()
                .unwrap();
            // A test binary that runs no test succeeds as well.
            let ran = String::from_utf8_lossy(&output.stdout).contains("1 passed");
            assert!(output.status.success() && ran, "{:?}", output);
            for line in String::from_utf8_lossy(&output.stderr).lines() {
                if line.starts_with("skipping") {
                    eprintln!("{}", line);
                }
            }
            return;
        };
        const TAKEN: u64 = 4 * 1024 * 1024;
        let dir = Path::new(&dir);
        let mut scratch = scratch_in(dir);
        let probe = probe_in(dir);
        let block = probe.block_size().unwrap();
        probe.write_all_at(&[1], block).unwrap();
        if probe.punch_hole(0, block).is_err() {
            eprintln!("skipping: the temporary directory cannot punch holes");
            return;
        }
        // The one file without a name this process has in the directory,
        // opened again through procfs.
        let device = fs::metadata(dir).unwrap().dev();
        let unnamed = || {
            let unnamed: Vec<_> = fs::read_dir("/proc/self/fd")
                .unwrap()
                .filter_map(|entry| {
                    let path = entry.unwrap().path();
                    let file = fs::metadata(&path).ok()?;
                    (file.is_file() && file.nlink() == 0 && file.dev() == device).then_some(path)
                })
                .collect();
            assert_eq!(unnamed.len(), 1, "{:?}", unnamed);
            fs::OpenOptions::new().write(true).open(&unnamed[0]).unwrap()
        };
        let take = |file: &fs::File, past: u64| {
            rustix::fs::fallocate(file, rustix::fs::FallocateFlags::KEEP_SIZE, past, TAKEN)
        };
        // Not every file system gives the room a file has past its end back
        // to a hole there: ext4 leaves a hole past the end of a file alone.
        let past = (16 * TAKEN).next_multiple_of(block);
        if let Err(e) = take(&unnamed(), past) {
            eprintln!(
                "skipping: the temporary directory takes no room past the end of a file: {}",
                e
            );
            return;
        }
        let taken = room(dir);
        probe.punch_hole(past, TAKEN).unwrap();
        if room(dir) + TAKEN > taken {
            eprintln!("skipping: the temporary directory gives no room past the end of a file back");
            return;
        }
        drop(probe);
        // Four runs to a merge, of which there are ten: a pass before the
        // last merge.
        let mut sorter = small(24 * 1024, 4);
        let mut count = 0u64;
        while sorter.runs.len() < 10 {
            sorter
                .push(&mut scratch, &mix(count).to_be_bytes(), &[0x5a; 100])
                .unwrap();
            count += 1;
        }
        let mut merge = sorter.finish();
        let file = unnamed();
        // Far past every block the sort can take: its runs and a merge.
        let end = (10 + 4 + 1) * scratch.block_size();
        let past = (16 * (end + TAKEN)).next_multiple_of(block);
        let before = room(dir);
        take(&file, past).unwrap();
        let taken = room(dir);
        assert!(taken >= before + TAKEN, "{} bytes of room, {} before", taken, before);
        while !merge.prepare(&mut scratch, u64::MAX).unwrap() {}
        assert!(scratch.block_count() * scratch.block_size() <= end);
        let left = room(dir);
        take(&file, past).unwrap();
        let again = room(dir);
        assert!(
            again >= left + TAKEN,
            "{} bytes of room taken again, {} before",
            again,
            left
        );
        assert_eq!(drain(merge, &mut scratch).len() as u64, count);
    }

    /// A pass that failed fails every step after it, whatever the budget,
    /// without reading anything again, and so does the merge. Given up, it
    /// gives every block back.
    #[test]
    fn failed_passes() {
        let (_tmp, mut scratch) = scratch("sort-failed-pass", 100);
        let mut sorter = small(1000, 3);
        for index in 0u64..500 {
            sorter.push(&mut scratch, &mix(index).to_be_bytes(), &[7; 50]).unwrap();
        }
        assert!(sorter.runs.len() > 3);
        let file = scratch.blocks_file().unwrap();
        let len = file.metadata().unwrap().len();
        file.write_all_at(&vec![0xff; usize::try_from(len).unwrap()], 0)
            .unwrap();
        let mut merge = sorter.finish();
        let e = loop {
            match merge.prepare(&mut scratch, 64) {
                Ok(done) => assert!(!done),
                Err(e) => break e,
            }
        };
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        for budget in [u64::MAX, 0, 64] {
            let e = merge.prepare(&mut scratch, budget).unwrap_err();
            assert_eq!(
                (e.kind(), e.to_string()),
                (io::ErrorKind::Other, "the sort failed before".to_string())
            );
        }
        assert_eq!(merge.next(&mut scratch).unwrap_err().kind(), io::ErrorKind::Other);
        merge.give_back(&mut scratch);
        nothing_left(&scratch);
    }

    /// A scratch file that does not hold what was written to it is an
    /// error, whatever it holds instead, and never more than that: in the
    /// last merge and in a pass before it. Given up, the merge gives every
    /// block back.
    #[test]
    fn changed_scratch_files() {
        type Damage = fn(&ScratchFile, u64);
        let damages: [(&str, Damage); 4] = [
            ("lengths", |file, len| {
                file.write_all_at(&vec![0xff; len as usize], 0).unwrap()
            }),
            ("zeroes", |file, len| {
                file.write_all_at(&vec![0; len as usize], 0).unwrap()
            }),
            ("a shorter file", |file, len| file.set_len(len / 2).unwrap()),
            ("an empty file", |file, _| file.set_len(0).unwrap()),
        ];
        for (what, damage) in damages {
            for most in [MOST_RUNS, 3] {
                let (_tmp, mut scratch) = scratch("sort-damage", 100);
                let mut sorter = small(1000, most);
                for index in 0u64..500 {
                    sorter.push(&mut scratch, &mix(index).to_be_bytes(), &[7; 50]).unwrap();
                }
                let len: u64 = sorter.runs.iter().map(|run| run.len).sum();
                let passes = sorter.runs.len() > most;
                assert_eq!(passes, most == 3);
                let file = scratch.blocks_file().unwrap();
                damage(file, file.metadata().unwrap().len());
                let mut merge = sorter.finish();
                let mut read = 0;
                let failed = loop {
                    match merge.next(&mut scratch) {
                        Ok(Some(_)) => read += 1,
                        Ok(None) => break false,
                        Err(_) => break true,
                    }
                    // No record takes less than its header.
                    assert!(read <= len, "{}", what);
                };
                // Zeroes are records without keys and bodies, which fail
                // only where a run does not end with one. A file that a
                // pass writes behind its end has zeroes where it was cut
                // off.
                let zeroes = what == "zeroes" || passes && what.ends_with("file");
                assert!(failed || zeroes, "{} after {} records", what, read);
                // A merge that failed does not go on with what it has.
                for _ in 0..3 {
                    match merge.next(&mut scratch) {
                        Err(e) => assert_eq!((failed, e.kind()), (true, io::ErrorKind::Other), "{}", what),
                        Ok(next) => assert!(!failed && next.is_none(), "{}", what),
                    }
                    match merge.prepare(&mut scratch, u64::MAX) {
                        Err(e) => assert_eq!((failed, e.kind()), (true, io::ErrorKind::Other), "{}", what),
                        Ok(prepared) => assert!(!failed && prepared, "{}", what),
                    }
                }
                merge.give_back(&mut scratch);
                nothing_left(&scratch);
            }
        }
    }

    /// How a run of [`random_sort`] sorts: how many records, with how many
    /// different keys, how long their bodies are at most and how many are
    /// as long as a body gets, with which limits, and with which budgets
    /// for its steps, of making room and of preparing the merge.
    #[derive(Clone, Copy, Debug)]
    struct Shape {
        records: u64,
        keys: u64,
        longest: u64,
        largest: u64,
        limits: SortLimits,
        room: u64,
        prepare: u64,
    }

    impl Shape {
        /// A shape that `random` picks, of a sort whose blocks have `size`
        /// bytes. Records as long as a body gets come with blocks of 4 KiB
        /// and more only, and one run in twenty-five has them.
        fn random(random: &mut Random, size: u64) -> Shape {
            let budget = |random: &mut Random| match random.below(4) {
                0 => u64::MAX,
                _ => 1 + random.below(700),
            };
            let (records, keys) = (random.below(400), 1 + random.below(30));
            // Mostly short bodies, and now and then long ones.
            let longest = random.below(5000) + 1;
            Shape {
                records,
                keys,
                longest: random.below(longest),
                largest: u64::from(size >= 4096 && random.below(25) == 0) * (1 + random.below(2)),
                limits: SortLimits {
                    memory: 1 + random.below(4000) as usize,
                    run_buffer_size: 1 + random.below(5000) as usize,
                    write_buffer_size: 1 + random.below(600) as usize,
                    runs: random.below(7) as usize,
                },
                room: budget(random),
                prepare: budget(random),
            }
        }
    }

    /// The errors a call of the scratch file fails with in the tests: one
    /// of the device, one of a file system that is full, and one of a file
    /// that is as long as it can get, which FAT has at 4 GiB.
    const ERRNOS: [Errno; 3] = [Errno::IO, Errno::NOSPC, Errno::FBIG];

    /// What a run of [`random_sort`] came to.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Sorted {
        /// How many runs the sort wrote.
        runs: usize,
        /// Whether passes merged them before the last merge.
        passes: bool,
        /// Whether the merge failed.
        failed: bool,
    }

    /// Sorts records in the shape `shape`, whose keys and bodies the seed
    /// `seed` picks, with `scratch` for its runs: it makes room and prepares
    /// the merge in steps of the budgets of the shape, and holds what goes
    /// out against a stable sort of the records. Then nothing is left in
    /// `scratch`: every block is back, and its file is empty.
    ///
    /// Where `faults` makes a call of the scratch file fail, what the sort
    /// promises holds. A run that cannot be written leaves the sort as it
    /// was, and the run goes on when it is written on. A merge that fails
    /// fails from then on, and gives every block back when it is given up.
    /// A punch or an emptying that fails changes nothing that goes out, and
    /// an emptying that fails leaves the file as long as it was, with every
    /// block back.
    fn random_sort(scratch: &mut Scratch, seed: u64, shape: Shape, faults: Option<(&Faults, Call)>) -> Sorted {
        let failed = || faults.is_some_and(|(faults, _)| faults.failed());
        // Whether the call that failed is of one of the kinds `calls`, and
        // failed where it had not before, which `before` says.
        let failed_now = |before: bool, calls: &[Call]| {
            faults.is_some_and(|(faults, call)| !before && faults.failed() && calls.contains(&call))
        };
        let mut random = Random(seed);
        let mut sorter = Sorter::with_limits(shape.limits);
        let mut expected = Vec::new();
        let mut largest = shape.largest;
        for index in 0..shape.records {
            let key = format!("{:04}", random.below(shape.keys)).into_bytes();
            let key = &key[..random.below(5) as usize];
            let mut body = index.to_le_bytes().to_vec();
            let len = if largest > 0 && random.below(shape.records) < 2 {
                largest -= 1;
                MAX_BODY_SIZE
            } else {
                random.below(shape.longest + 1) as usize
            };
            body.resize(len.max(body.len()), index as u8);
            // Room first, in steps, as a listing makes it.
            loop {
                let before = failed();
                match sorter.make_room(scratch, shape.room) {
                    Ok(true) => break,
                    Ok(false) => {}
                    Err(e) => {
                        assert!(failed_now(before, &[Call::Create, Call::Write]), "{}", e);
                        check_run_writer(&sorter, scratch);
                    }
                }
            }
            sorter.push(scratch, key, &body).unwrap();
            expected.push((key.to_vec(), body));
        }
        expected.sort_by(|one, other| one.0.cmp(&other.0));
        let runs = sorter.runs.len() + usize::from(sorter.run_writer.is_some());
        let mut merge = sorter.finish();
        let before = failed();
        let prepared = loop {
            match merge.prepare(scratch, shape.prepare) {
                Ok(true) => break Ok(()),
                Ok(false) => {}
                Err(e) => break Err(e),
            }
        };
        let merged = prepared.and_then(|()| {
            let mut index = 0;
            while let Some((key, body)) = merge.next(scratch)? {
                let (expected_key, expected_body) = &expected[index];
                assert!(
                    key == expected_key.as_slice() && body == expected_body.as_slice(),
                    "record {}",
                    index
                );
                index += 1;
            }
            assert_eq!(index, expected.len());
            Ok(())
        });
        if let Err(e) = &merged {
            // A merge that failed fails from then on.
            assert!(failed_now(before, &[Call::Create, Call::Read, Call::Write]), "{}", e);
            for _ in 0..2 {
                assert_eq!(
                    merge.prepare(scratch, u64::MAX).unwrap_err().kind(),
                    io::ErrorKind::Other
                );
                assert_eq!(merge.next(scratch).unwrap_err().kind(), io::ErrorKind::Other);
            }
        }
        // Given up, the merge gives every block back, and the file is
        // empty, unless emptying it failed.
        merge.give_back(scratch);
        assert_eq!(scratch.blocks_in_use(), 0);
        if let Some(file) = scratch.blocks_file() {
            let len = file.metadata().unwrap().len();
            let kept = faults.is_some_and(|(faults, call)| call == Call::Truncate && faults.failed());
            assert!(len == 0 || kept, "{}", len);
        }
        Sorted {
            runs,
            passes: runs > shape.limits.most_runs(),
            failed: merged.is_err(),
        }
    }

    /// Runs of [`random_sort`] with many seeds and shapes, and blocks of
    /// every size: records with few keys and many, short and long, some as
    /// long as a body gets, with limits from the smallest on, in steps of
    /// every size, against a stable sort.
    #[test]
    fn sorts_against_a_stable_sort() {
        let tmp = TempDir::new("sort-reference");
        let (mut runs, mut passes) = (0, 0);
        for seed in 0..300u64 {
            let size = BLOCK_SIZES[seed as usize % BLOCK_SIZES.len()];
            let mut scratch = scratch_in(&tmp.0).with_block_size(size);
            let shape = Shape::random(&mut Random(seed), size);
            let sorted = random_sort(&mut scratch, seed, shape, None);
            runs += usize::from(sorted.runs > 0);
            passes += usize::from(sorted.passes);
        }
        // Most runs spilled, and many had passes.
        assert!(runs > 200 && passes > 50, "{} {}", runs, passes);
    }

    /// The shapes of the sorts whose every call of the scratch file fails
    /// once: tiny limits, so that a few hundred records take many runs and
    /// passes that merge two or three runs, in blocks smaller than many
    /// records, and in blocks of a page.
    const SWEPT: [(u64, Shape); 2] = [
        (
            64,
            Shape {
                records: 70,
                keys: 9,
                longest: 150,
                largest: 0,
                limits: SortLimits {
                    memory: 600,
                    run_buffer_size: 1,
                    write_buffer_size: 40,
                    runs: 2,
                },
                room: 50,
                prepare: 70,
            },
        ),
        (
            4096,
            Shape {
                records: 200,
                keys: 30,
                longest: 900,
                largest: 0,
                limits: SortLimits {
                    memory: 3000,
                    run_buffer_size: 1000,
                    write_buffer_size: 300,
                    runs: 3,
                },
                room: u64::MAX,
                prepare: 500,
            },
        ),
    ];

    /// Every call of the scratch file fails once, in a sort of its own,
    /// for every call such a sort makes: the one that makes the file,
    /// every write of a run and of a pass, every read of a pass and of the
    /// last merge, every punch and every emptying. What comes of each
    /// failure is what the sort promises, see [`random_sort`], and nothing
    /// is left behind.
    #[test]
    fn failed_calls_of_a_sort() {
        let tmp = TempDir::new("sort-faults");
        let mut failed = 0;
        for (size, shape) in SWEPT {
            let (sorted, calls) = {
                let faults = Faults::new();
                let sorted = random_sort(&mut scratch_in(&tmp.0).with_block_size(size), 7, shape, None);
                (sorted, Call::ALL.map(|call| faults.calls(call)))
            };
            assert!(sorted.runs > 3 && sorted.passes && !sorted.failed, "{:?}", sorted);
            assert!(calls.iter().all(|&count| count > 0), "{:?}", calls);
            for (call, count) in Call::ALL.into_iter().zip(calls) {
                for nth in 1..=count {
                    let faults = Faults::new();
                    faults.fail(call, nth, ERRNOS[nth as usize % ERRNOS.len()]);
                    let mut scratch = scratch_in(&tmp.0).with_block_size(size);
                    random_sort(&mut scratch, 7, shape, Some((&faults, call)));
                    assert!(faults.failed(), "{:?} {}", call, nth);
                    failed += 1;
                }
            }
        }
        eprintln!("failed_calls_of_a_sort: {} calls failed, one in each sort", failed);
    }

    /// The variable that says for how many seconds the soak tests run, of
    /// this module and of the scratch space.
    const SOAK: &str = "UAPI16_TEST_SOAK_SECONDS";

    /// Says which seed a run had where it failed.
    struct Seed(u64);

    impl Drop for Seed {
        fn drop(&mut self) {
            if std::thread::panicking() {
                eprintln!("the sort with the seed {} failed", self.0);
            }
        }
    }

    /// Runs of [`random_sort`] whose seeds, shapes, sizes of blocks and
    /// failures are as good as random, half of them with a call that fails,
    /// for as many seconds as the variable says. It is skipped without it.
    #[test]
    fn soak() {
        let Some(seconds) = env::var(SOAK).ok() else {
            eprintln!("skipping: {} says for how many seconds to run", SOAK);
            return;
        };
        let seconds: u64 = seconds.parse().unwrap();
        let tmp = TempDir::new("sort-soak");
        let started = Instant::now();
        let first = mix(u64::from(started.elapsed().subsec_nanos()) ^ u64::from(std::process::id()));
        let mut random = Random(first);
        let (mut runs, mut failed, mut passes) = (0u64, 0u64, 0u64);
        while started.elapsed() < Duration::from_secs(seconds) {
            let seed = random.below(u64::MAX);
            let _seed = Seed(seed);
            let mut picks = Random(seed);
            let size = BLOCK_SIZES[picks.below(BLOCK_SIZES.len() as u64) as usize];
            let shape = Shape::random(&mut picks, size);
            let faults = Faults::new();
            let failing = (picks.below(2) == 0).then(|| Call::ALL[picks.below(5) as usize]);
            if let Some(call) = failing {
                let errno = ERRNOS[picks.below(3) as usize];
                faults.fail(call, 1 + picks.below(1000), errno);
            }
            let failing = failing.map(|call| (&faults, call));
            let mut scratch = scratch_in(&tmp.0).with_block_size(size);
            let sorted = random_sort(&mut scratch, seed, shape, failing);
            runs += 1;
            failed += u64::from(faults.failed());
            passes += u64::from(sorted.passes);
        }
        eprintln!(
            "soak: {} sorts in {} s, {} with passes, {} with a call that failed, from the seed {}",
            runs, seconds, passes, failed, first
        );
    }

    /// The variables that tell the test binary, run again by [`measured`],
    /// how many records to sort, how many bytes of them to keep in memory
    /// and how many runs to merge at once.
    const RECORDS: &str = "UAPI16_TEST_SORT_RECORDS";
    const MEMORY: &str = "UAPI16_TEST_SORT_MEMORY";
    const RUNS: &str = "UAPI16_TEST_SORT_RUNS";
    /// What the line starts with that says what was measured, which the
    /// harness does not say of a test of this module, such as one that has
    /// been running for over 60 seconds.
    const MEASURED: &str = "sorted:";
    /// How many bytes of the runs a step of the measured sort reads before
    /// its first record.
    const STEP: u64 = 4 * 1024 * 1024;

    /// The resident memory of this process that is its own, in bytes, which
    /// the kernel reports in kilobytes: RssAnon, without the pages of the
    /// files it has mapped. Those of the test binary come and go with the
    /// file system it is on, and are none of the sort's. A kernel before
    /// Linux 4.5 does not tell the two apart, and all that is resident is
    /// taken there.
    fn resident() -> u64 {
        let status = fs::read_to_string("/proc/self/status").unwrap();
        let field = |name: &str| status.lines().find_map(|line| line.strip_prefix(name));
        let line = field("RssAnon:").or_else(|| field("VmRSS:")).unwrap();
        let kilobytes: u64 = line.trim().trim_end_matches("kB").trim().parse().unwrap();
        kilobytes * 1024
    }

    /// How many bytes of room the files without a name take that this
    /// process has open in the file system of the directory `dir`: its
    /// scratch files there.
    fn room(dir: &Path) -> u64 {
        let device = fs::metadata(dir).unwrap().dev();
        let open = fs::read_dir("/proc/self/fd").unwrap();
        // The descriptor of the listing itself is gone by the time it is
        // looked at.
        let files = open.filter_map(|entry| fs::metadata(entry.unwrap().path()).ok());
        files
            .filter(|file| file.is_file() && file.nlink() == 0 && file.dev() == device)
            .map(|file| file.blocks() * ST_BLOCKS_UNIT)
            .sum()
    }

    /// How many bytes of data the files without a name hold that this
    /// process has open in the file system of the directory `dir`, as
    /// SEEK_DATA and SEEK_HOLE find them: what of its scratch files there
    /// is not a hole. Unlike their room it leaves out what the file system
    /// took for them past their ends.
    fn data(dir: &Path) -> u64 {
        let device = fs::metadata(dir).unwrap().dev();
        let open = fs::read_dir("/proc/self/fd").unwrap();
        // The descriptor of the listing itself is gone by the time it is
        // looked at.
        let files = open.filter_map(|entry| {
            let path = entry.unwrap().path();
            let file = fs::metadata(&path).ok()?;
            let scratch = file.is_file() && file.nlink() == 0 && file.dev() == device;
            scratch.then(|| fs::File::open(&path).ok()).flatten()
        });
        let mut total = 0;
        for file in files {
            let mut at = 0;
            while let Ok(start) = rustix::fs::seek(&file, SeekFrom::Data(at)) {
                let end = rustix::fs::seek(&file, SeekFrom::Hole(start)).unwrap();
                total += end - start;
                at = end;
            }
        }
        total
    }

    /// Sorts `count` records with a key of 25 bytes and a body of 140
    /// bytes, which come in an order that is as good as random, with
    /// `memory` bytes of them in memory and `most` runs in a merge. Checks
    /// that they go out in order and that the memory of the process stays
    /// within what the records in memory and the buffers of a merge take,
    /// however many runs and passes that comes to. Where the scratch file
    /// takes holes, its data stays within that of the records and of the
    /// blocks the merges did not give back yet. Its length stays within
    /// that of the records and of a block for each run and for each run of
    /// a merge, also without holes.
    fn sort_records(count: u64, memory: usize, most: usize) {
        let tmp = TempDir::new("sort-measure");
        let mut scratch = scratch_in(&tmp.0);
        let size = scratch.block_size();
        let before = resident();
        let mut sorter = Sorter::with_limits(SortLimits { memory, ..limits(most) });
        let started = Instant::now();
        let (mut most_resident, mut most_room, mut most_data) = (0, 0, 0);
        let mut key = Vec::new();
        for index in 0..count {
            let random = mix(index);
            key.clear();
            key.extend_from_slice(format!("usr\0share\0p{:05}\0f{:07}", random % 50_000, random >> 40).as_bytes());
            sorter.push(&mut scratch, &key, &[0x5a; 140]).unwrap();
            if index % 4096 == 0 {
                most_resident = most_resident.max(resident());
            }
        }
        let pushed = started.elapsed();
        let lengths: Vec<u64> = sorter.runs.iter().map(|run| run.len).collect();
        let (runs, written) = (lengths.len(), lengths.iter().sum::<u64>());
        let again = planned(&lengths, most);
        most_room = most_room.max(room(&tmp.0));
        most_data = most_data.max(data(&tmp.0));
        let mut merge = sorter.finish();
        // The passes, a step at a time. What is measured between the steps
        // takes time of its own, which is not that of the passes: data()
        // seeks through every hole of the scratch file.
        let mut passed = pushed;
        let (mut measuring_passes, mut measuring_merge) = (Duration::ZERO, Duration::ZERO);
        while !merge.prepare(&mut scratch, STEP).unwrap() {
            let measuring = Instant::now();
            most_resident = most_resident.max(resident());
            most_room = most_room.max(room(&tmp.0));
            most_data = most_data.max(data(&tmp.0));
            if merge.passes.is_some() {
                measuring_passes += measuring.elapsed();
                passed = started.elapsed();
            }
        }
        let last_merge = room(&tmp.0);
        let length = scratch.block_count() * size;
        let mut last = Vec::new();
        let mut merged = 0u64;
        while let Some((key, body)) = merge.next(&mut scratch).unwrap() {
            assert!(last.as_slice() <= key && body.len() == 140);
            last.clear();
            last.extend_from_slice(key);
            merged += 1;
            if merged % 4096 == 0 {
                most_resident = most_resident.max(resident());
            }
            if merged % (1 << 20) == 0 {
                let measuring = Instant::now();
                most_room = most_room.max(room(&tmp.0));
                most_data = most_data.max(data(&tmp.0));
                measuring_merge += measuring.elapsed();
            }
        }
        assert_eq!(merged, count);
        let holes = scratch.punches();
        println!(
            "{} {} records, {} runs of which a merge takes {}, {} MiB written and {} MiB again in passes, \
             {:.2} s to take them, {:.2} s for the passes and {:.2} s to merge, \
             resident {} KiB before and {} KiB at most, scratch file of {} MiB with {} MiB of data at most, \
             in {} MiB of room at most, {} MiB as the last merge began and {} MiB at the end, {}",
            MEASURED,
            count,
            runs,
            most,
            written >> 20,
            again >> 20,
            pushed.as_secs_f64(),
            (passed - pushed - measuring_passes).as_secs_f64(),
            (started.elapsed() - passed - measuring_merge).as_secs_f64(),
            before / 1024,
            most_resident / 1024,
            length >> 20,
            most_data >> 20,
            most_room >> 20,
            last_merge >> 20,
            room(&tmp.0) >> 20,
            if holes { "with holes" } else { "without holes" },
        );
        // The file takes the blocks of the runs, each of which leaves the
        // end of its last one empty, and those of a merge: a block more for
        // each of its runs, and one for the run it makes.
        assert!(
            length <= written + (runs + runs.min(most) + 1) as u64 * size,
            "a file of {} bytes for {} of records",
            length,
            written
        );
        // The data of the records, and what the readers of a merge did not
        // give back yet: a block of each of its runs, and the block of the
        // run it makes, and the block of the file system each run ends in.
        if holes {
            let block = probe_in(&tmp.0).block_size().unwrap();
            let held = (runs.min(most) + 1) as u64 * size + 2 * runs as u64 * block;
            assert!(
                most_data <= written + held,
                "{} bytes of data for {} of records",
                most_data,
                written
            );
        }
        // The records in memory with where they start, a buffer and a key
        // for each run of a merge, what a pass writes at a time, and room
        // for what an allocator keeps around.
        let buffers = runs.min(most) * (RUN_BUFFER_SIZE + MAX_KEY_SIZE);
        let allowed = (memory + FIRST_MEMORY + buffers + WRITE_BUFFER_SIZE) as u64;
        const SLACK: u64 = 8 * 1024 * 1024;
        assert!(
            most_resident <= before + allowed + SLACK,
            "{} -> {}",
            before,
            most_resident
        );
        merge.give_back(&mut scratch);
        nothing_left(&scratch);
    }

    /// The number the variable `variable` says, if it is set.
    fn number<T: FromStr<Err: fmt::Debug>>(variable: &str) -> Option<T> {
        env::var(variable).ok().map(|value| value.parse().unwrap())
    }

    /// Runs the test binary again to sort `count` records in a process
    /// that does nothing else, so that its memory is that of the sort. It
    /// keeps `memory` bytes of records in memory and merges `most` runs at
    /// once.
    fn measured(count: u64, memory: usize, most: usize) {
        let output = Command::new(env::current_exe().unwrap())
            .args(["--exact", "sort::tests::memory_is_bounded", "--nocapture"])
            .env(RECORDS, count.to_string())
            .env(MEMORY, memory.to_string())
            .env(RUNS, most.to_string())
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "{}\n{}",
            said,
            String::from_utf8_lossy(&output.stderr)
        );
        // The harness can have its own words in front on the same line.
        if let Some(measured) = said.lines().find_map(|line| line.find(MEASURED).map(|at| &line[at..])) {
            println!("{}", measured);
        }
    }

    /// The memory of a sort is that of the records it holds and of a
    /// buffer for each run of a merge, however many records it sorts.
    #[test]
    fn memory_is_bounded() {
        match number(RECORDS) {
            Some(count) => sort_records(
                count,
                number(MEMORY).unwrap_or(MEMORY_LIMIT),
                number(RUNS).unwrap_or(MOST_RUNS),
            ),
            None => measured(250_000, MEMORY_LIMIT, MOST_RUNS),
        }
    }

    /// The same where the runs are so many that three passes merge them
    /// before the last merge: a quarter of a megabyte of records in
    /// memory, and four runs in a merge.
    #[test]
    fn memory_is_bounded_through_passes() {
        measured(250_000, 256 * 1024, 4);
    }

    /// The same for a million records.
    #[test]
    #[ignore = "sorts a million records"]
    fn memory_is_bounded_for_a_million_records() {
        measured(1_000_000, MEMORY_LIMIT, MOST_RUNS);
    }

    /// The same for ten million records, with a scratch file of
    /// gigabytes.
    #[test]
    #[ignore = "sorts ten million records"]
    fn memory_is_bounded_for_ten_million_records() {
        measured(10_000_000, MEMORY_LIMIT, MOST_RUNS);
    }

    /// The same for ten million records in runs of a megabyte, eight of
    /// which a merge takes: three passes before the last merge.
    #[test]
    #[ignore = "sorts ten million records in three passes"]
    fn memory_is_bounded_for_ten_million_records_through_passes() {
        measured(10_000_000, 1024 * 1024, 8);
    }

    /// The same for a hundred and twenty million records, which are more
    /// runs than a merge takes at once: a pass before the last merge, and
    /// a scratch file of twenty gigabytes.
    #[test]
    #[ignore = "sorts a hundred and twenty million records"]
    fn memory_is_bounded_for_more_runs_than_a_merge_takes() {
        measured(120_000_000, MEMORY_LIMIT, MOST_RUNS);
    }

    /// A sort and a merge can go to another thread.
    #[test]
    fn send() {
        fn send<T: Send>() {}
        send::<Sorter>();
        send::<Merge>();
    }
}
