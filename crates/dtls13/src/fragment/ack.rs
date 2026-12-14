//! Which received records to acknowledge, and when (RFC 9147 §7, §7.1).

use std::time::Instant;

use crate::codec::{Ack, Encode, List, RecordNumber};

use crate::fragment::error::FragmentError;

/// The default number of record numbers an [`AckTracker`] keeps (64;
/// docs/DESIGN.md §5.4: "ACKs are best effort").
pub const DEFAULT_MAX_ACK_RECORDS: usize = 64;
/// The most record numbers one ACK can carry: `record_numbers<0..2^16-1>`
/// of 16-byte items.
pub const MAX_RECORDS_PER_ACK: usize = 0xffff / 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Entry {
    rn: RecordNumber,
    /// Already carried by an ACK we wrote.
    sent: bool,
}

/// The DTLS 1.3 records to acknowledge (RFC 9147 §7), bounded, and when
/// an ACK is due.
///
/// The handshake layer calls [`record`](Self::record) for each received
/// record whose handshake fragments were all processed or buffered (never
/// for a record with a fragment that was dropped: "Implementations MUST
/// NOT acknowledge records containing handshake messages or fragments
/// which have not been processed or buffered"), schedules an ACK when RFC
/// 9147 §7.1 asks for one, and calls [`clear`](Self::clear) when the
/// peer's next flight starts ("Implementations can accomplish this by
/// clearing their ACK list upon receiving the start of the next flight").
///
/// When the tracker is full, the lowest record number already carried by
/// an ACK is forgotten first, else the lowest one.
#[derive(Clone, Debug)]
pub struct AckTracker {
    max: usize,
    /// Sorted by record number, no duplicates.
    entries: Vec<Entry>,
    deadline: Option<Instant>,
}

impl Default for AckTracker {
    fn default() -> Self {
        Self {
            max: DEFAULT_MAX_ACK_RECORDS,
            entries: Vec::new(),
            deadline: None,
        }
    }
}

impl AckTracker {
    /// A tracker keeping up to `max_records` record numbers (1 to
    /// [`MAX_RECORDS_PER_ACK`]).
    pub fn new(max_records: usize) -> Result<Self, FragmentError> {
        if max_records == 0 || max_records > MAX_RECORDS_PER_ACK {
            return Err(FragmentError::InvalidConfig(
                "max ACK records must be 1 to 4095",
            ));
        }
        Ok(Self {
            max: max_records,
            ..Self::default()
        })
    }

    /// Notes a received record to acknowledge. Returns true if it is kept:
    /// false if it was already noted, or if the tracker is full and the new
    /// record is the one forgotten (lower than every kept record, none of
    /// which an ACK carried yet).
    pub fn record(&mut self, rn: RecordNumber) -> bool {
        let at = match self.entries.binary_search_by_key(&rn, |e| e.rn) {
            Ok(_) => return false,
            Err(at) => at,
        };
        self.entries.insert(at, Entry { rn, sent: false });
        if self.entries.len() > self.max {
            let victim = self.entries.iter().position(|e| e.sent).unwrap_or(0);
            self.entries.remove(victim);
            return victim != at;
        }
        true
    }

    /// The record numbers noted, in increasing order.
    #[cfg(any(test, feature = "unstable-internals"))]
    pub fn records(&self) -> impl Iterator<Item = RecordNumber> + '_ {
        self.entries.iter().map(|e| e.rn)
    }

    /// The number of record numbers noted.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True if no record number is noted.
    #[cfg(feature = "unstable-internals")]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// True if any noted record was not carried by an ACK yet.
    #[cfg(any(test, feature = "unstable-internals"))]
    pub fn has_unsent(&self) -> bool {
        self.entries.iter().any(|e| !e.sent)
    }

    /// Asks for an ACK at `at` (keeps an earlier request). For a partly
    /// received flight, `now + `[`RetransmitTimer::ack_delay`](crate::fragment::RetransmitTimer::ack_delay);
    /// for an out-of-order fragment, a complete final flight or an
    /// empty ACK (RFC 9147 §7.1), `now`.
    pub fn schedule(&mut self, at: Instant) {
        self.deadline = Some(match self.deadline {
            Some(d) => d.min(at),
            None => at,
        });
    }

    /// When an ACK is due, if one was asked for.
    pub fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    /// True if an ACK is due at `now`.
    pub fn is_due(&self, now: Instant) -> bool {
        self.deadline.is_some_and(|d| now >= d)
    }

    /// Cancels a scheduled ACK (the responding flight is being sent
    /// instead, which acknowledges implicitly).
    #[cfg(feature = "unstable-internals")]
    pub fn cancel(&mut self) {
        self.deadline = None;
    }

    /// Forgets every record number and cancels a scheduled ACK: the peer's
    /// next flight has started.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.deadline = None;
    }

    /// Writes an ACK body (the `ACK` struct, content type 26) into `out`
    /// and returns its length; the scheduled ACK is done.
    ///
    /// Only records of epoch `ack_epoch` or lower are named (RFC 9147 §7:
    /// "ACK records MUST be sent with an epoch which is equal to or higher
    /// than the record which is being acknowledged"); `ack_epoch` is the
    /// epoch the ACK will be sealed in. If `out` cannot hold them all,
    /// records not yet carried by an ACK go first ("if space is limited,
    /// implementations SHOULD favor including records which have not yet
    /// been acknowledged"). The numbers are in increasing order. The ACK
    /// may be empty (§7.1: "it may be necessary to send an ACK which does
    /// not contain any record numbers").
    pub fn write_ack(&mut self, ack_epoch: u64, out: &mut [u8]) -> Result<usize, FragmentError> {
        if out.len() < 2 {
            return Err(FragmentError::BufferTooSmall { needed: 2 });
        }
        let room = (out.len().saturating_sub(2) / 16).min(MAX_RECORDS_PER_ACK);
        let eligible = |e: &&mut Entry| e.rn.epoch <= ack_epoch;
        let mut chosen: Vec<usize> = Vec::with_capacity(room.min(self.entries.len()));
        for pass_sent in [false, true] {
            for (i, e) in self.entries.iter_mut().enumerate() {
                if chosen.len() >= room {
                    break;
                }
                if e.sent == pass_sent && eligible(&e) {
                    chosen.push(i);
                }
            }
        }
        chosen.sort_unstable();
        let mut numbers = Vec::with_capacity(chosen.len());
        for &i in &chosen {
            if let Some(e) = self.entries.get_mut(i) {
                e.sent = true;
                numbers.push(e.rn);
            }
        }
        let ack = Ack {
            record_numbers: List::from_items(&numbers),
        };
        let n = ack
            .encode_into(out)
            .map_err(|_| FragmentError::BufferTooSmall {
                needed: numbers.len().saturating_mul(16).saturating_add(2),
            })?;
        self.deadline = None;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{Decode, Reader};

    fn rn(epoch: u64, seq: u64) -> RecordNumber {
        RecordNumber {
            epoch,
            sequence_number: seq,
        }
    }

    fn decode(buf: &[u8]) -> Vec<RecordNumber> {
        let mut r = Reader::new(buf);
        let ack = Ack::decode(&mut r).unwrap();
        r.finish().unwrap();
        ack.record_numbers.iter().collect()
    }

    #[test]
    fn sorted_deduplicated_and_epoch_filtered() {
        let mut t = AckTracker::default();
        assert!(t.record(rn(2, 5)));
        assert!(t.record(rn(0, 1)));
        assert!(!t.record(rn(2, 5)));
        assert!(t.record(rn(3, 0)));
        let mut out = [0u8; 100];
        let n = t.write_ack(2, &mut out).unwrap();
        assert_eq!(decode(&out[..n]), [rn(0, 1), rn(2, 5)]);
        let n = t.write_ack(3, &mut out).unwrap();
        assert_eq!(decode(&out[..n]), [rn(0, 1), rn(2, 5), rn(3, 0)]);
    }

    #[test]
    fn unsent_first_when_space_is_short() {
        let mut t = AckTracker::default();
        for s in 0..4 {
            t.record(rn(2, s));
        }
        let mut out = [0u8; 2 + 32];
        let n = t.write_ack(2, &mut out).unwrap();
        assert_eq!(decode(&out[..n]), [rn(2, 0), rn(2, 1)]);
        let n = t.write_ack(2, &mut out).unwrap();
        assert_eq!(decode(&out[..n]), [rn(2, 2), rn(2, 3)]);
        assert!(!t.has_unsent());
    }

    #[test]
    fn bounded() {
        let mut t = AckTracker::new(3).unwrap();
        for s in 0..3 {
            t.record(rn(2, s));
        }
        let mut out = [0u8; 2 + 16];
        t.write_ack(2, &mut out).unwrap(); // sends (2,0)
        t.record(rn(2, 10));
        assert_eq!(
            t.records().collect::<Vec<_>>(),
            [rn(2, 1), rn(2, 2), rn(2, 10)]
        );
        t.record(rn(2, 11));
        assert_eq!(
            t.records().collect::<Vec<_>>(),
            [rn(2, 2), rn(2, 10), rn(2, 11)]
        );
        // a new record lower than every kept (unsent) one is the one dropped
        let mut t = AckTracker::new(2).unwrap();
        assert!(t.record(rn(2, 5)));
        assert!(t.record(rn(2, 6)));
        assert!(!t.record(rn(2, 1)));
        assert_eq!(t.records().collect::<Vec<_>>(), [rn(2, 5), rn(2, 6)]);
        assert!(AckTracker::new(0).is_err());
        assert!(AckTracker::new(4096).is_err());
    }

    #[test]
    fn empty_ack_and_small_buffer() {
        let mut t = AckTracker::default();
        let mut out = [0u8; 2];
        assert_eq!(t.write_ack(0, &mut out).unwrap(), 2);
        assert_eq!(out, [0, 0]);
        assert_eq!(
            t.write_ack(0, &mut out[..1]),
            Err(FragmentError::BufferTooSmall { needed: 2 })
        );
    }
}
