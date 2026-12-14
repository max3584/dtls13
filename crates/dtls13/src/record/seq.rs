//! Reconstructing the full sequence number and epoch of a DTLS 1.3 record
//! from the bits in its header (RFC 9147 §4.2.2).

/// The width of the sequence number field of a unified header: the S bit
/// (RFC 9147 §4: "0 means an 8-bit sequence number, 1 means 16-bit").
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SeqLen {
    /// 8 bits (S = 0).
    Eight,
    /// 16 bits (S = 1).
    Sixteen,
}

impl SeqLen {
    /// The field width in bits.
    pub const fn bits(self) -> u32 {
        match self {
            Self::Eight => 8,
            Self::Sixteen => 16,
        }
    }

    /// The field width in bytes.
    pub const fn bytes(self) -> usize {
        match self {
            Self::Eight => 1,
            Self::Sixteen => 2,
        }
    }

    /// The width given by the S bit.
    pub const fn from_s_bit(s: bool) -> Self {
        if s { Self::Sixteen } else { Self::Eight }
    }

    /// Whether the S bit is set for this width.
    #[cfg(feature = "unstable-internals")]
    pub const fn s_bit(self) -> bool {
        matches!(self, Self::Sixteen)
    }
}

/// The full 64-bit sequence number of a record whose header carries its low
/// 8 or 16 bits (`len`) as `wire` (already unmasked, RFC 9147 §4.2.3).
///
/// RFC 9147 §4.2.2: "implementations SHOULD reconstruct the sequence number
/// by computing the full sequence number which is numerically closest to
/// one plus the sequence number of the highest successfully deprotected
/// record in the current epoch". `next_expected` is that "one plus"
/// ([`ReplayWindow::next_expected`](crate::record::ReplayWindow::next_expected)).
///
/// Of the numbers in `0..=2^64-1` whose low bits are `wire`, the one
/// closest to `next_expected` is returned. When two are equally close
/// (the true distance is exactly half the wire range), the larger one wins,
/// as in QUIC's packet number decoding (RFC 9000 Appendix A.3); RFC 9147
/// does not say. Bits of `wire` above the field width are ignored.
pub fn reconstruct_seq(next_expected: u64, wire: u16, len: SeqLen) -> u64 {
    let range: u128 = 1u128 << len.bits();
    let mask = range.wrapping_sub(1);
    let expected = u128::from(next_expected);
    let base = (expected & !mask) | (u128::from(wire) & mask);
    let max = u128::from(u64::MAX);
    let mut best = base;
    let candidates = [base.checked_sub(range), base.checked_add(range)];
    for c in candidates.into_iter().flatten() {
        if c > max {
            continue;
        }
        let d_best = best.abs_diff(expected);
        let d_c = c.abs_diff(expected);
        if d_c < d_best || (d_c == d_best && c > best) {
            best = c;
        }
    }
    // `base` itself is at most expected | mask <= 2^64 - 1, and other
    // candidates are checked against `max`
    u64::try_from(best).unwrap_or(u64::MAX)
}

/// The epoch of a DTLS 1.3 record whose header carries the low two bits
/// `epoch_bits` (RFC 9147 §4.2.2), among the epochs `held` (those with read
/// keys, in any order), given the epoch `current` (the newest one a record
/// deprotected in).
///
/// In the order of RFC 9147 §4.2.2:
///
/// 1. `current`, if it is held and its bits match: "If the epoch bits
///    match those of the current epoch ...".
/// 2. Otherwise the newest held epoch older than `current` whose bits
///    match: "implementations SHOULD use the most recent past epoch which
///    has matching bits".
/// 3. Otherwise the oldest held epoch newer than `current` whose bits
///    match. RFC 9147 §8 says "the requirements above preclude receiving a
///    newer record", but the read keys of the next epoch are installed
///    when the KeyUpdate arrives, before the peer uses them; the RFC
///    algorithm does not cover that epoch, so it comes last.
///
/// `None` when no held epoch matches. The record layer holds at most
/// [`MAX_READ_EPOCHS`](crate::record::MAX_READ_EPOCHS) consecutive epochs, and
/// three consecutive epochs differ in their two low bits, so there at most
/// one epoch matches and the order does not change the result.
pub fn reconstruct_epoch(held: &[u64], current: u64, epoch_bits: u8) -> Option<u64> {
    let bits = u64::from(epoch_bits & 3);
    let matches = |e: &&u64| **e & 3 == bits;
    if bits == current & 3 && held.contains(&current) {
        return Some(current);
    }
    if let Some(e) = held.iter().filter(|e| **e < current).filter(matches).max() {
        return Some(*e);
    }
    held.iter()
        .filter(|e| **e > current)
        .filter(matches)
        .min()
        .copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn examples() {
        use SeqLen::*;
        // RFC 9147 §4.2.2 with 8 bits: expected 0x100, wire 0xff -> 0xff
        assert_eq!(reconstruct_seq(0x100, 0xff, Eight), 0xff);
        assert_eq!(reconstruct_seq(0x100, 0x01, Eight), 0x101);
        // exactly half the range away: the larger
        assert_eq!(reconstruct_seq(0x100, 0x80, Eight), 0x180);
        assert_eq!(reconstruct_seq(0, 0xffff, Sixteen), 0xffff);
        assert_eq!(reconstruct_seq(0, 0x80, Eight), 0x80);
        assert_eq!(reconstruct_seq(u64::MAX, 0, Eight), u64::MAX - 0xff);
        assert_eq!(reconstruct_seq(u64::MAX, 0xff, Eight), u64::MAX);
        // upper bits of `wire` are ignored with 8 bits
        assert_eq!(reconstruct_seq(5, 0x1206, Eight), 6);
    }

    #[test]
    fn epochs() {
        assert_eq!(reconstruct_epoch(&[2, 3], 3, 2), Some(2));
        assert_eq!(reconstruct_epoch(&[2, 3, 4], 3, 0), Some(4));
        assert_eq!(reconstruct_epoch(&[3, 4], 4, 2), None);
        // 2 and 6 share their low bits: current first, then older, then
        // newer
        assert_eq!(reconstruct_epoch(&[2, 6], 6, 2), Some(6));
        assert_eq!(reconstruct_epoch(&[10, 6, 2], 6, 2), Some(6));
        assert_eq!(reconstruct_epoch(&[10, 2], 6, 2), Some(2));
        assert_eq!(reconstruct_epoch(&[10, 2, 14], 6, 2), Some(2));
        assert_eq!(reconstruct_epoch(&[14, 10], 6, 2), Some(10));
        assert_eq!(reconstruct_epoch(&[5, 2], 6, 2), Some(2));
    }
}
