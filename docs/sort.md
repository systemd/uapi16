# The sort of the manifest builder

A manifest lists its file objects in the order of their names, and the
builder takes them in any order: a walk reads a directory in the order
the file system has it, and a tool that builds an image adds the file
objects of its files as it writes them. So the builder sorts them, in
src/uapi16/sort.rs. Memory doesn't grow with the number of files: the
records take 32 MiB, and what does not fit goes to blocks of a scratch
file, see [scratch-files.md](scratch-files.md). A manifest whose records
fit into memory is sorted there, and no disk is touched for it.

Each picture below plays a part of the sort on an example small enough
to watch. [images/generate.py](images/generate.py) makes them from a
model of the code, which it checks against what the tests of the code
pin.

## The order of the names

![Six names sorted by their bytes and by their keys](images/sort-order.svg)

The specification orders names component by component, each by its
bytes, so that a directory comes right before what is in it. That is not
the order of the names as strings: `EFI/BOOT` comes before `EFI-old`,
although `/` is a larger byte than `-`. So the sort does not sort the
names. It sorts keys made of them, see `Order::sort_key()` in listing.rs:
a key is the name with a 0 byte for every `/`. No name has a 0 byte, so
in the keys the separator sorts before any other byte, and the keys sort
by their bytes in the order of the names.

## Runs

![Records gather in memory and are written to blocks of the scratch file as sorted runs](images/sort-runs.svg)

A record is a file object in a compact form, behind a header with the
length of its key and of its body. The records gather in memory one
behind the other, and a list says where each of them starts. Once the
records and that list take 32 MiB, the list is sorted by the keys of the
records, and where keys are equal by where the records start, which
keeps records with the same key in the order they came. The records
themselves stay where they are. Then they are written in the order of
the list to blocks of the scratch file, as a run, and memory is cleared
for the next ones. A run takes whole blocks of 1 MiB and fills its last
one only as far as it goes, which is little next to the 32 MiB of a
run. All runs are in the one scratch file.

Once no more records come, what is still in memory is sorted there, and
stays there.

## The merge

![Three runs and the records in memory are merged into the manifest](images/sort-merge.svg)

The merge hands the records out in order, one at a time. Each run is
read through a buffer of its own, of 64 KiB, and a heap of the runs
finds the run whose next record has the smallest key. That record is
held against the next one left in memory. Where keys are equal, the
earlier run goes first, and memory last, as the records came in that
order.

What the merge read of a run is not read again. Once it has read past a
block of a run, it gives the block back, and the scratch space punches
it, which gives its room back to the file system where the file system
can do that. While the manifest is written, the scratch file gives its
room back, and once every block is back, the file is emptied.

## Passes

![A pass merges runs 1 to 3 and 4 to 7 into blocks the merges gave back, and the last merge takes the four runs left](images/sort-passes.svg)

A merge takes 512 runs at once: as many buffers of 64 KiB as fit into
the 32 MiB that the records took. That is about 16 GiB of records. Where
the sort wrote more runs than that, a pass merges some of them first.
A merge of a pass writes a longer run, and that run stands where the
runs it was made of stood, so the runs stay in the order of their
records.

A pass merges just enough runs for every merge after it to be a full
one. A merge of n runs leaves n - 1 runs fewer. The pass leaves the
largest power of 512 below the number of runs, with full merges and one
smaller merge, which comes first, and the runs it does not need stay as
they are. With 512 runs at once, that comes to this:

| runs | merges of the passes | runs left |
|---|---|---|
| up to 512 | none | all |
| 513 | one of 2 | 512 |
| 600 | one of 89 | 512 |
| 1024 | one of 2, one of 512 | 512 |
| 10000 | one of 291, 18 of 512 | 512 |
| 262144, which is 512 * 512 | 512 of 512 | 512 |
| 262145 | one of 2, then 512 of 512 | 512 |

So up to about 16 GiB of records need no pass, and up to about 8 TiB
one. A record is written once and read once, and once more for each
pass it is in.

A merge of a pass gives back the blocks of the runs it reads as it
goes, and the run it writes takes blocks that were given back before the
file grows. So the scratch file takes about the room of the records also
during the passes, also on a file system that can't punch holes, as FAT,
where a block that was given back keeps its room until it is handed out
again. A file system can take more room than the data of a file that
grows at its end, for what it expects to be written there: xfs takes up
to 8 GiB past the end. Once the passes are over nothing more is written,
so a hole past the end of the file gives that room back before the last
merge.

## In steps

Nothing in the sort does an unbounded amount of work at once. A run is
written in parts, and so is what has to happen before the first record
goes out: the end of a run that was half written, the passes, and the
first read of every run. Each part is as large as the budget of its
step. The records in memory are sorted in one go, before they are
written as a run and at the end, which takes longer than a part of a
run, but there are never more of them than 32 MiB hold and the one
record that went over. A step of a merge reads more than its budget
where the buffers of its runs run low, a buffer of every run at most.

## The pictures

They are SVG files with CSS animations and no script, so that they play
where GitHub shows them as images, and they stand still for a viewer who
asks for reduced motion. This writes them again from
docs/images/generate.py:

    python3 docs/images/generate.py
