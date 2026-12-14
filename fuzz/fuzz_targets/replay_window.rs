//! A sequence of checks and accepts into a `ReplayWindow`, compared with a
//! set-based model of RFC 9147 §4.5.1 (docs/DESIGN.md §9.3).
#![no_main]

use std::collections::BTreeSet;

use dtls13::record::{ReplayCheck, ReplayWindow};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&size, ops)) = data.split_first() else {
        return;
    };
    let size = 32 + usize::from(size) * 4; // 32 ..= 1052
    let Ok(mut w) = ReplayWindow::new(size) else {
        assert!(size > 1024);
        return;
    };
    let mut seen = BTreeSet::new();
    let mut cur = 0u64;
    for op in ops.chunks(3) {
        let [kind, a, b] = [op[0], *op.get(1).unwrap_or(&0), *op.get(2).unwrap_or(&0)];
        let step = i64::from(i16::from_be_bytes([a, b]));
        cur = match kind & 3 {
            0 => cur.saturating_add_signed(step),
            1 => cur.saturating_add_signed(step * 1000),
            2 => u64::MAX - u64::from(u16::from_be_bytes([a, b])),
            _ => cur.saturating_add_signed(step % 40),
        };
        let want = match seen.last() {
            None => ReplayCheck::New,
            Some(&r) if cur > r => ReplayCheck::New,
            Some(&r) if r - cur >= size as u64 => ReplayCheck::TooOld,
            Some(_) if seen.contains(&cur) => ReplayCheck::Duplicate,
            Some(_) => ReplayCheck::New,
        };
        assert_eq!(w.check(cur), want);
        if kind & 4 != 0 {
            assert_eq!(w.accept(cur), want);
            if want == ReplayCheck::New {
                seen.insert(cur);
                // keep the model small: nothing left of the window matters
                let right = *seen.last().unwrap();
                let left = right.saturating_sub(size as u64);
                seen = seen.split_off(&left);
            }
        }
        assert_eq!(w.highest(), seen.last().copied());
    }
});
