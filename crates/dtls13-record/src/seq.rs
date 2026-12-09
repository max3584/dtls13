//! Reconstructing the full sequence number and epoch of a DTLS 1.3 record
//! from the bits in its header (RFC 9147 §4.2.2).

/// The full 64-bit sequence number of a record whose header carries its low
/// 8 bits (`sixteen_bit == false`) or 16 bits (`sixteen_bit == true`), as
/// `wire` (already unmasked, RFC 9147 §4.2.3).
///
/// RFC 9147 §4.2.2: "implementations SHOULD reconstruct the sequence number
/// by computing the full sequence number which is numerically closest to
/// one plus the sequence number of the highest successfully deprotected
/// record in the current epoch". `next_expected` is that "one plus"
/// ([`ReplayWindow::next_expected`](crate::ReplayWindow::next_expected)).
///
/// Of the numbers in `0..=2^64-1` whose low bits are `wire`, the one
/// closest to `next_expected` is returned. When two are equally close
/// (the true distance is exactly half the wire range), the larger one wins,
/// as in QUIC's packet number decoding (RFC 9000 Appendix A.3): reordering
/// usually delays old records less than a sender jumps ahead. Bits of
/// `wire` above the field width are ignored.
pub fn reconstruct_seq(next_expected: u64, wire: u16, sixteen_bit: bool) -> u64 {
    let bits: u32 = if sixteen_bit { 16 } else { 8 };
    let range: u128 = 1u128 << bits;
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
/// keys), given the epoch `current` (the newest one a record deprotected
/// in).
///
/// - If `current` is held and matches, `current`. RFC 9147 §4.2.2: "If the
///   epoch bits match those of the current epoch ...".
/// - Otherwise the oldest held epoch newer than `current` that matches:
///   read keys for the epoch after a KeyUpdate are installed before the
///   peer uses them (RFC 9147 §8).
/// - Otherwise the newest held epoch older than `current` that matches:
///   "implementations SHOULD use the most recent past epoch which has
///   matching bits".
///
/// `None` when no held epoch matches. The record layer holds at most
/// [`MAX_READ_EPOCHS`](crate::MAX_READ_EPOCHS) consecutive epochs, so at
/// most one matches and the order above only matters for other callers.
pub fn reconstruct_epoch(held: &[u64], current: u64, epoch_bits: u8) -> Option<u64> {
    let bits = u64::from(epoch_bits & 3);
    let matches = |e: &&u64| **e & 3 == bits;
    if bits == current & 3 && held.contains(&current) {
        return Some(current);
    }
    if let Some(e) = held.iter().filter(|e| **e > current).filter(matches).min() {
        return Some(*e);
    }
    held.iter()
        .filter(|e| **e < current)
        .filter(matches)
        .max()
        .copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn examples() {
        // RFC 9147 §4.2.2 with 8 bits: expected 0x100, wire 0xff -> 0xff
        assert_eq!(reconstruct_seq(0x100, 0xff, false), 0xff);
        assert_eq!(reconstruct_seq(0x100, 0x01, false), 0x101);
        // exactly half the range away: the larger
        assert_eq!(reconstruct_seq(0x100, 0x80, false), 0x180);
        assert_eq!(reconstruct_seq(0, 0xffff, true), 0xffff);
        assert_eq!(reconstruct_seq(0, 0x80, false), 0x80);
        assert_eq!(reconstruct_seq(u64::MAX, 0, false), u64::MAX - 0xff);
        assert_eq!(reconstruct_seq(u64::MAX, 0xff, false), u64::MAX);
        // upper bits of `wire` are ignored with 8 bits
        assert_eq!(reconstruct_seq(5, 0x1206, false), 6);
    }

    #[test]
    fn epochs() {
        assert_eq!(reconstruct_epoch(&[2, 3], 3, 2), Some(2));
        assert_eq!(reconstruct_epoch(&[2, 3, 4], 3, 0), Some(4));
        assert_eq!(reconstruct_epoch(&[3, 4], 4, 2), None);
        // 2 and 6 share their low bits: current first, then newer, then older
        assert_eq!(reconstruct_epoch(&[2, 6], 6, 2), Some(6));
        assert_eq!(reconstruct_epoch(&[2, 6, 10], 6, 2), Some(6));
        assert_eq!(reconstruct_epoch(&[2, 10], 6, 2), Some(10));
        assert_eq!(reconstruct_epoch(&[2, 5], 6, 2), Some(2));
    }
}
