//! Oblivious PING notification aggregation (T053, D8/FR-004).

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

// 4,096 one-hot pair bits: up to 2,051 pairs per device (512 contacts × 4 devices + 3 own devices,
// design/multi-device.md §4.2) with headroom. Must equal protocol-core's `Notification.MaxBits`.
pub const DIGEST_BYTES: usize = 512;
pub const MAX_BIT: u16 = (DIGEST_BYTES * 8) as u16;
/// The digest is accumulated in 64-bit words: the same constant-time scan visits every word for
/// every (client, signal), with 8× fewer operations than a byte-wide scan (it offsets the 8× larger
/// digest). The bytes are the words in little-endian order, so bit `b` stays at byte `b >> 3`, bit
/// `b & 7`, exactly as before.
const DIGEST_WORDS: usize = DIGEST_BYTES / 8;

/// A decoded signal: a buddy's one-hot `bit` to set under an aggregation `label`. `bit` MUST be
/// `< MAX_BIT`; `oblivious_aggregate` enforces this at the trust boundary.
#[derive(Clone, Copy)]
pub struct Signal {
    pub label: u64,
    pub bit: u16,
}

// Test-only instrumentation: counts per-word visits in `ct_set_bit`, so a unit test can assert the
// scan is data-independent (every digest word visited for every (client, signal) regardless of
// label match). Only present in `cfg(test)` builds.
#[cfg(test)]
thread_local! {
    static WORD_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Constant-time set of `bit` in `digest` when `cond`. Scans ALL digest words and conditionally
/// sets the target word, so the word touched is not revealed by a data-dependent index.
fn ct_set_bit(digest: &mut [u64; DIGEST_WORDS], bit: u16, cond: Choice) {
    let word_idx = bit >> 6;
    let mask = 1u64 << (bit & 63);
    for (i, d) in digest.iter_mut().enumerate() {
        let is_target = (i as u16).ct_eq(&word_idx);
        let set = cond & is_target;
        let with_bit = *d | mask;
        d.conditional_assign(&with_bit, set);
        #[cfg(test)]
        WORD_VISITS.with(|c| c.set(c.get() + 1));
    }
}

/// The wire form: the words in little-endian order (bit `b` at byte `b >> 3`, bit `b & 7`).
fn to_bytes(words: &[u64; DIGEST_WORDS]) -> [u8; DIGEST_BYTES] {
    let mut out = [0u8; DIGEST_BYTES];
    for (chunk, w) in out.as_chunks_mut::<8>().0.iter_mut().zip(words) {
        *chunk = w.to_le_bytes();
    }
    out
}

/// Oblivious aggregation: for each client label, OR the one-hot bit of every signal whose label
/// matches. EVERY signal is scanned for EVERY client identically, so the access pattern depends
/// only on the public batch/client counts — never on which signal belongs to which client. One
/// `DIGEST_BYTES` digest is emitted per client (an all-zero carrier when the client has no waiting
/// mail), so the per-client output is uniform and reveals only "some buddy has mail", never which.
///
/// Panics if any signal carries `bit >= MAX_BIT` — a malformed-protocol error caught loudly at the
/// boundary rather than silently dropping the notification (bit positions are public, not secret).
pub fn oblivious_aggregate(signals: &[Signal], client_labels: &[u64]) -> Vec<[u8; DIGEST_BYTES]> {
    assert!(
        signals.iter().all(|s| s.bit < MAX_BIT),
        "signal bit must be < {MAX_BIT}"
    );
    client_labels
        .iter()
        .map(|&client| {
            let mut digest = [0u64; DIGEST_WORDS];
            for sig in signals {
                let matches = sig.label.ct_eq(&client);
                ct_set_bit(&mut digest, sig.bit, matches);
            }
            to_bytes(&digest)
        })
        .collect()
}

/// Read one bit out of a digest (helper for callers/tests).
pub fn get_bit(digest: &[u8; DIGEST_BYTES], bit: u16) -> bool {
    (digest[(bit >> 3) as usize] >> (bit & 7)) & 1 == 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregation_visits_every_word_regardless_of_match() {
        let sigs = vec![Signal { label: 1, bit: 0 }, Signal { label: 1, bit: 1 }];

        WORD_VISITS.with(|c| c.set(0));
        let _ = oblivious_aggregate(&sigs, &[1, 2, 3]); // all-/partly-matching
        let matching = WORD_VISITS.with(|c| c.get());

        WORD_VISITS.with(|c| c.set(0));
        let _ = oblivious_aggregate(&sigs, &[7, 8, 9]); // none matching
        let non_matching = WORD_VISITS.with(|c| c.get());

        let expected = sigs.len() * 3 * DIGEST_WORDS;
        assert_eq!(matching, expected);
        assert_eq!(non_matching, expected); // scan is independent of label matches
    }

    #[test]
    fn word_layout_matches_the_byte_layout() {
        // Bit b must land at byte b >> 3, bit b & 7 — the layout every client reads.
        for bit in [0u16, 7, 8, 63, 64, 511, 512, MAX_BIT - 1] {
            let out = oblivious_aggregate(&[Signal { label: 5, bit }], &[5]);
            let mut want = [0u8; DIGEST_BYTES];
            want[(bit >> 3) as usize] = 1 << (bit & 7);
            assert_eq!(out[0], want, "bit {bit}");
        }
    }
}
