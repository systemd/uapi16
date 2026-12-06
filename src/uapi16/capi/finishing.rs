// SPDX-License-Identifier: LGPL-2.1-or-later
//! [`Finishing`], what a writer or a computation works with until a finish
//! takes it.

use super::*;

/// What a writer or a computation works with until a finish takes it, and
/// what that finish came to after that.
#[derive(Debug)]
pub(super) enum Finishing<W, T> {
    /// What it works with, while it is not finished.
    Open(W),
    /// What the finish came to, which a finish that comes again returns.
    Finished(Result<T, uapi16_error>),
    /// Neither: a call that takes it out failed and did not put it back,
    /// as a walk of a manifest writer that failed, or it is out for such a
    /// call right now.
    Ended,
}

impl<W, T> Finishing<W, T> {
    /// What it works with, unless it is finished: one that is takes nothing
    /// more.
    pub(super) fn working(&mut self) -> Result<&mut W, uapi16_error> {
        match self {
            Finishing::Open(work) => Ok(work),
            Finishing::Finished(_) | Finishing::Ended => Err(uapi16_error::ended()),
        }
    }

    /// What it works with, taken out for a call that consumes it, unless it
    /// is finished. It is ended until that call puts back what came of it,
    /// and stays ended where the call failed.
    pub(super) fn take(&mut self) -> Result<W, uapi16_error> {
        match mem::replace(self, Finishing::Ended) {
            Finishing::Open(work) => Ok(work),
            other => {
                *self = other;
                Err(uapi16_error::ended())
            }
        }
    }
}

impl<W, T: Clone> Finishing<W, T> {
    /// What `finish` comes to with what it works with the first time, and
    /// the same again for every finish after that.
    pub(super) fn finish(&mut self, finish: impl FnOnce(W) -> Result<T, uapi16_error>) -> Result<T, uapi16_error> {
        let finished = match mem::replace(self, Finishing::Ended) {
            Finishing::Open(work) => finish(work),
            Finishing::Finished(finished) => finished,
            Finishing::Ended => return Err(uapi16_error::ended()),
        };
        *self = Finishing::Finished(finished.clone());
        finished
    }
}
