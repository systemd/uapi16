# The scratch file of the manifest builder

The manifest builder keeps what does not fit into memory in one scratch
file: the runs of its sort, see [sort.md](sort.md), and the table of the
hard links with the first names of its groups, once they outgrow 8 MiB.
A manifest of a small tree needs none, and nothing is opened for it.
src/uapi16/scratch.rs hands the file out in blocks, ScratchFile and
OwnFiles in sys.rs make it and keep it, and hardlink.rs has the table.

Each picture below plays a part of it on an example small enough to
watch. [images/generate.py](images/generate.py) makes them from a model
of the code, which it checks against what the tests of the code pin.

## Where it is, and how it is handed out

![The scratch file is made without a name, handed out in blocks, and blocks given back are handed out again](images/scratch-files.svg)

A manifest that is created as a file, with `create_at()`, keeps its
scratch file in the directory it is created in, which has room for the
manifest as well, where the file system there can make it without a
name. Any other keeps it in the directory `TMPDIR` names, or in /var/tmp
where it names none: /tmp is often memory, and what goes here is what
did not fit into memory. So does one that is created on a file system
that can't make a file without a name, such as FAT.

The scratch file has no name. It is made with `O_TMPFILE`, and with
`O_EXCL`, which says that it never gets one, and it is gone once it is
closed, also when the process dies. Where the file system of the
directory for temporary files can't make such a file, as FAT can't, the
file is made with a name nobody can guess, and the name is removed at
once. Next to a manifest it never gets a name: whoever may open files
there could open it while it has the name, and change what the manifest
keeps in it, which becomes the signed part. So a file with a name is
made only in the directory for temporary files, which has to be trusted
anyway, and only where its file system keeps the file to its owner: the
file is the caller's, and its mode gives nobody else anything. FAT
mounted with a mask that lets others in doesn't, and the file is
refused there.

On btrfs the file is made without copy on write. The table of the hard
links writes its pages over and over, and with copy on write btrfs puts
every page it writes back in a new place, and for a large tree spends
most of the time waiting for room for the metadata of the copies. So the
scratch file goes without the checksums btrfs keeps of the data of
files, as every file on ext4 and xfs does.

The file is handed out in blocks of 1 MiB, and the first block makes
it. Whoever takes a block has it to itself until it gives it back. A
block that is given back is punched, which gives its room back to the
file system where it can do that, and it is handed out again before the
file grows, the block given back last first. So the file is never longer
than the most blocks that were used at one time, also where no hole can
be punched. Once every block is back, the file is emptied.

The directory can be in the tree that the manifest lists, and a file
system can show a file without a name all the same: NFS shows a file
that was unlinked while it is open under a name of its own, and so can
FUSE. So the scratch file is one of the files of the manifest's own,
which a walk passes over. The walk knows it by its inode and by its
status, as a file system can give two files one inode number. And the
file stays open until the manifest is written or given up: NFS and FUSE
remove such a name some time after the file was closed, and a walk that
came to the name in between would list the file, or fail on it. So a
manifest makes one scratch file at most.

## The table of the hard links

![Groups go into pages by the hash of their inode, and the table grows by splitting a page at a time](images/hardlink-table.svg)

Every inode with more than one name gets a group: its key, which is the
inode with its device and mount, or the `inodeToken` a caller gave; its
token; where its first name is; and what its file is like, which every
other name of it is held against. A group takes 176 bytes, and a page of
4 KiB has room for 23 of them.

A group goes into the page its key belongs into, by a hash of the key.
The hasher has random keys, so that a tree can't choose inode numbers
that all go to one page. Where that page is full, the group goes into
the next page with room, and the full page gets a mark: a lookup goes on
past a page with the mark, and stops at one without it. The last page
passes groups on to a page behind it, never back to the first one.
Nothing is ever taken out, so nothing needs to be marked as gone.

The table grows a page at a time, by linear hashing. Its level is a
number of pages, a power of two. A key belongs into the page the hash
gives modulo twice the level, or modulo the level where the first is a
page that is not split yet. Once one more group would take the table
over three quarters of the room of its level, a round of splits begins.
Every group that comes while a round goes on splits two pages first, so
it waits for two splits at most, and the round is over after half as
many groups as the level has pages. A split takes every group out of the
page it splits and out of the pages behind it that groups pass, and
places them again: those whose hash says so go to the page the split
adds, behind all the others. The pages before it stay as they are: no
group goes to a page before its own, and the split moves no group but
those of the page it splits. So every mark stays as it would be in a
table built anew. Once all pages of the level are split, the level is
twice what it was. The groups end up where a doubling of the table would
put them, but no page is copied, and the table never holds two copies of
its pages.

A group gets its token once the manifest is written and asks for it: the
next number from 1 on. So the tokens count up in the order of the
manifest, as the specification wants.

## The table on disk

![On disk a split writes the page it adds first, and the pages it changed take their places in memory after](images/hardlink-disk.svg)

Up to 8 MiB, with the room a round needs, the table and the first names
are in memory. Past that, the pages and the first names go to blocks of
the scratch file, between those of the sort, and memory keeps 251 of the
pages: page n in place n mod 251. 251 is a prime, so the two pages of a
split, a power of two apart, never push each other out.

A split, and a group that goes past the page its key belongs into,
change several pages at once. They work on copies of the pages they
change, and write the pages that are new to the file first. Only then do
the copies take the places of the pages in memory, which writes nothing
and can't fail. Where the place of a page holds another page that
changed, the page waits beside the cache, and the next such change
writes it out first. So a split that fails, as on a disk that is full,
leaves the table as it was before it, the splits before it stay, and the
next group tries that split again.

On FAT, a file can't be larger than 4 GiB, and the sort, the table and
the first names share the one scratch file. So there it holds about 3e7
file objects, and fewer where files have several names, which take room
of their own: about 5e6 files with two names each fill it. FAT itself
has no hard links, so that is a tree from another file system.
