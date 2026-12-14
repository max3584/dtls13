//! The anti-replay window (RFC 9147 §4.5.1, RFC 6347 §4.1.2.6, after RFC
//! 4303 §3.4.3).

use core::fmt;

use crate::record::error::Misuse;

/// The smallest replay window: RFC 6347 §4.1.2.6, "A minimum window size
/// of 32 MUST be supported".
pub const MIN_REPLAY_WINDOW: usize = 32;

/// The largest replay window this crate supports. The bitmap has this many
/// bits whatever the configured size (128 bytes per epoch).
pub const MAX_REPLAY_WINDOW: usize = 1024;

/// The default: 128 records (docs/DESIGN.md §5.3). RFC 6347 §4.1.2.6
/// prefers 64 for DTLS 1.2 "as the default", and RFC 9147 §4.5.1 asks for a
/// window "large enough to handle any plausible reordering"; 128 is both.
pub const DEFAULT_REPLAY_WINDOW: usize = 128;

const WORDS: usize = MAX_REPLAY_WINDOW / 64;
const INDEX_MASK: u64 = (MAX_REPLAY_WINDOW as u64) - 1;

/// What the window says about a sequence number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReplayCheck {
    /// Not seen, and inside the window or right of it.
    New,
    /// Seen before.
    Duplicate,
    /// Left of the window: too old to tell, so refused.
    TooOld,
}

/// A sliding window of the sequence numbers received in one epoch.
///
/// The right edge is the highest sequence number accepted; the window
/// covers the `size` numbers ending there. A number right of the window is
/// new, a number left of it is refused, and a number inside is new unless
/// its bit is set. [`ReplayWindow::accept`] is the only way to move the
/// window, and the record layer calls it only after a record deprotected
/// correctly (RFC 9147 §4.5.1: "The window MUST NOT be updated due to a
/// received record until that record has been deprotected successfully").
///
/// The bitmap is a ring of [`MAX_REPLAY_WINDOW`] bits indexed by the low
/// bits of the sequence number; moving the right edge clears the bits it
/// passes, so the work per call is bounded by [`MAX_REPLAY_WINDOW`] bit
/// operations whatever the jump.
#[derive(Clone)]
pub struct ReplayWindow {
    size: u64,
    right: Option<u64>,
    bits: [u64; WORDS],
}

impl ReplayWindow {
    /// An empty window of `size` records.
    ///
    /// # Errors
    ///
    /// [`Misuse::ReplayWindowSize`] when `size` is outside
    /// [`MIN_REPLAY_WINDOW`]..=[`MAX_REPLAY_WINDOW`].
    pub fn new(size: usize) -> Result<Self, Misuse> {
        if !(MIN_REPLAY_WINDOW..=MAX_REPLAY_WINDOW).contains(&size) {
            return Err(Misuse::ReplayWindowSize(size));
        }
        Ok(Self {
            size: size as u64,
            right: None,
            bits: [0; WORDS],
        })
    }

    /// The window size in records.
    #[cfg(any(test, feature = "unstable-internals"))]
    pub fn size(&self) -> usize {
        // size <= MAX_REPLAY_WINDOW, so it fits
        usize::try_from(self.size).unwrap_or(MAX_REPLAY_WINDOW)
    }

    /// The highest sequence number accepted, if any.
    #[cfg(feature = "unstable-internals")]
    pub fn highest(&self) -> Option<u64> {
        self.right
    }

    /// One more than the highest sequence number accepted, or 0: the
    /// reference point of sequence number reconstruction (RFC 9147
    /// §4.2.2). Saturates at `2^64 - 1`.
    pub fn next_expected(&self) -> u64 {
        self.right.map_or(0, |r| r.saturating_add(1))
    }

    fn slot(seq: u64) -> (usize, u64) {
        let index = seq & INDEX_MASK;
        // index < 1024: the word is index / 64, the bit index % 64
        let word = usize::try_from(index >> 6).unwrap_or(0);
        (word, 1u64 << (index & 63))
    }

    fn is_set(&self, seq: u64) -> bool {
        let (word, bit) = Self::slot(seq);
        self.bits.get(word).is_some_and(|w| w & bit != 0)
    }

    fn set(&mut self, seq: u64, on: bool) {
        let (word, bit) = Self::slot(seq);
        if let Some(w) = self.bits.get_mut(word) {
            if on {
                *w |= bit;
            } else {
                *w &= !bit;
            }
        }
    }

    /// What the window says about `seq`, without changing it.
    pub fn check(&self, seq: u64) -> ReplayCheck {
        let Some(right) = self.right else {
            return ReplayCheck::New;
        };
        if seq > right {
            return ReplayCheck::New;
        }
        // seq <= right
        if right.wrapping_sub(seq) >= self.size {
            return ReplayCheck::TooOld;
        }
        if self.is_set(seq) {
            ReplayCheck::Duplicate
        } else {
            ReplayCheck::New
        }
    }

    /// Marks `seq` as received if it is new, moving the right edge if it is
    /// right of the window. Returns what [`ReplayWindow::check`] said
    /// before; the window changes only when that is [`ReplayCheck::New`].
    ///
    /// Call this only for a record that deprotected correctly.
    pub fn accept(&mut self, seq: u64) -> ReplayCheck {
        let check = self.check(seq);
        if check != ReplayCheck::New {
            return check;
        }
        match self.right {
            Some(right) if seq > right => {
                let gap = seq.wrapping_sub(right);
                if gap >= MAX_REPLAY_WINDOW as u64 {
                    self.bits = [0; WORDS];
                } else {
                    // clear the slots of right+1 ..= seq, which still hold
                    // bits of numbers MAX_REPLAY_WINDOW lower
                    let mut s = right;
                    while s != seq {
                        s = s.wrapping_add(1);
                        self.set(s, false);
                    }
                }
                self.right = Some(seq);
            }
            Some(_) => {}
            None => {
                self.bits = [0; WORDS];
                self.right = Some(seq);
            }
        }
        self.set(seq, true);
        ReplayCheck::New
    }
}

impl fmt::Debug for ReplayWindow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReplayWindow")
            .field("size", &self.size)
            .field("highest", &self.right)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes() {
        assert_eq!(
            ReplayWindow::new(31).unwrap_err(),
            Misuse::ReplayWindowSize(31)
        );
        assert_eq!(
            ReplayWindow::new(1025).unwrap_err(),
            Misuse::ReplayWindowSize(1025)
        );
        assert_eq!(ReplayWindow::new(32).unwrap().size(), 32);
        assert_eq!(ReplayWindow::new(1024).unwrap().size(), 1024);
    }

    #[test]
    fn edges() {
        let mut w = ReplayWindow::new(64).unwrap();
        assert_eq!(w.next_expected(), 0);
        assert_eq!(w.accept(100), ReplayCheck::New);
        assert_eq!(w.next_expected(), 101);
        // 100 - 63 = 37 is the left edge, inside; 36 is outside
        assert_eq!(w.check(37), ReplayCheck::New);
        assert_eq!(w.check(36), ReplayCheck::TooOld);
        assert_eq!(w.accept(37), ReplayCheck::New);
        assert_eq!(w.accept(37), ReplayCheck::Duplicate);
        assert_eq!(w.accept(100), ReplayCheck::Duplicate);
        // far ahead: everything before the new left edge is old
        assert_eq!(w.accept(100_000), ReplayCheck::New);
        assert_eq!(w.check(100), ReplayCheck::TooOld);
        assert_eq!(w.check(100_000 - 63), ReplayCheck::New);
        assert_eq!(w.check(100_000 - 64), ReplayCheck::TooOld);
        // the top of the sequence space
        assert_eq!(w.accept(u64::MAX), ReplayCheck::New);
        assert_eq!(w.next_expected(), u64::MAX);
        assert_eq!(w.accept(u64::MAX), ReplayCheck::Duplicate);
        assert_eq!(w.accept(u64::MAX - 1), ReplayCheck::New);
    }
}
