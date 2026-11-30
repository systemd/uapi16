// SPDX-License-Identifier: LGPL-2.1-or-later
//! Standard output, as the tool writes to it.

use std::fs::File;
use std::io::{self, Write};
use std::os::fd::AsFd;

/// Standard output of the tool: what `--help` and the like print, and a
/// manifest that goes to no file.
///
/// It is written through a descriptor of its own and not through
/// [`io::Stdout`], which takes a write that fails with EBADF for one that
/// succeeded. With a standard output that can't be written, such as one
/// that is open for reading, a manifest would be lost that way and the
/// tool would exit with 0. An error says that it is one of standard
/// output, also once the library has passed it on.
pub(crate) struct StandardOutput(File);

impl StandardOutput {
    /// What an error of standard output starts with.
    const NAME: &'static str = "standard output";

    /// Standard output of the process.
    pub(crate) fn open() -> io::Result<StandardOutput> {
        let descriptor = io::stdout().as_fd().try_clone_to_owned();
        let file = descriptor.map(File::from).map_err(StandardOutput::named)?;
        Ok(StandardOutput(file))
    }

    /// The error `error` of standard output, which says so. It keeps its
    /// kind, which is what a write that was interrupted is tried again
    /// for.
    fn named(error: io::Error) -> io::Error {
        io::Error::new(error.kind(), format!("{}: {}", StandardOutput::NAME, error))
    }
}

impl Write for StandardOutput {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf).map_err(StandardOutput::named)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush().map_err(StandardOutput::named)
    }
}
