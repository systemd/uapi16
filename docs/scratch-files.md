# The scratch files of the manifest builder

The manifest builder keeps what does not fit into memory in scratch
files: the runs of its sort, see [sort.md](sort.md), and the table of
the hard links once it outgrows 8 MiB. A manifest of a small tree needs
none, and nothing is opened for it. src/uapi16/scratch.rs hands the
files out and takes them back, ScratchFile and OwnFiles in sys.rs make
them and keep them, and hardlink.rs has the table.

Each picture below plays a part of it on an example small enough to
watch. [images/generate.py](images/generate.py) makes them from a model
of the code, which it checks against what the tests of the code pin.

## Where they are, and how they come and go

![Scratch files are made without a name, given back emptied, and handed out again](images/scratch-files.svg)

A manifest that is created as a file, with `create_at()`, keeps its
scratch files in the directory it is created in, which has room for the
manifest as well. Any other keeps them in the directory `TMPDIR` names,
or in /var/tmp where it names none: /tmp is often memory, and what goes
here is what did not fit into memory.

A scratch file has no name. It is made with `O_TMPFILE`, and with
`O_EXCL`, which says that it never gets one, and it is gone once it is
closed, also when the process dies. Where the file system can't make
such a file, as FAT can't, the file is made with a name nobody can
guess, and the name is removed at once.

The directory can be in the tree that the manifest lists, and a file
system can show a file without a name all the same: NFS shows a file
that was unlinked while it is open under a name of its own, and so can
FUSE. So every scratch file is one of the files of the manifest's own,
which a walk passes over. The walk knows them by their inode and by
their status, as a file system can give two files one inode number.

A file that is given back is not closed. NFS and FUSE remove the name of
such a file some time after it was closed, and a walk that came to the
name in between would list the file, or fail on it. So a file that is
given back is only emptied, which gives its room back, and it stays
open. It is handed out again before a new file is made, so no more files
are made than are used at one time. They are closed with the builder.

## The table of the hard links

![Groups go into pages by the hash of their inode, overflow into the next page, and the table doubles](images/hardlink-table.svg)

Every inode with more than one name gets a group: its key, which is the
inode with its device and mount, or the `inodeToken` a caller gave; its
token; where its first name is; and what its file is like, which every
other name of it is held against. A group takes 176 bytes, and a page of
4 KiB has room for 23 of them.

A group goes into the page its key hashes to. The hasher has random
keys, so that a tree can't choose inode numbers that all go to one page.
Where that page is full, the group goes into the next page with room,
and the full page gets a mark: a lookup goes on past a page with the
mark, and stops at one without it. Nothing is ever taken out, so nothing
needs to be marked as gone. Before a group takes the table over three
quarters of its room, the table doubles: its pages are read one after
the other, and every group is placed again in a table of twice the
pages.

A group gets its token once the manifest is written and asks for it: the
next number from 1 on. So the tokens count up in the order of the
manifest, as the specification wants.

## The table on disk

![A table on disk doubles from scratch file A into B, and later from B into A](images/hardlink-disk.svg)

Up to 8 MiB, with the room a doubling needs, the table and the first
names are in memory. Past that, the pages go to one scratch file and the
first names to another, and memory keeps 251 of the pages, page n in
place n mod 251. 251 is a prime, so the two pages that a page splits
into when the table doubles, n and n + N, never push each other out.

A table on disk doubles into a second scratch file. The old pages are
read 256 at a time, and their groups are placed again in the new file,
through the pages in memory. The old file is only read, so a doubling
that fails half way, as on a disk that is full, gives the new file back,
and the table goes on with the old one as it was. Once the doubling is
done, the old file is given back. The next doubling is handed it again,
so a table on disk takes turns between two files for its pages, however
often it doubles. Where the sort was handed the file in between, the
next doubling makes a new one.

So a manifest makes at most four scratch files: the runs of the sort,
the first names, and two for the pages of the table. A file that could
not be emptied when it was given back is not handed out again, and the
next file that is needed is a new one.
