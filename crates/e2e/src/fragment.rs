//! Fragmentation and reassembly (spec §11.5).

use siggy_proto::UnixTime;

use crate::endpoint::OpenError;
use crate::message::{MAX_FRAGMENTS, MAX_PLAINTEXT, SignalMessage};

/// Seconds after which an incomplete fragment set is discarded (spec §11.5).
pub const FRAGMENT_TIMEOUT: u64 = 30;
/// Incomplete fragment sets kept at once; the oldest is dropped beyond this.
/// Only the authenticated peer can create sets, so this bounds memory against
/// a misbehaving peer (at most 8 × 16 × 49 136 bytes).
pub const MAX_PENDING_SETS: usize = 8;

/// An incomplete fragment set, keyed by `(sender_ephemeral, fragment_id)`.
struct FragmentSet {
    key: [u8; 32],
    id: u64,
    count: u64,
    chunks: Vec<Option<Vec<u8>>>,
    /// The sequence number of the envelope that carried each chunk. A set
    /// held under a key that is not pinned yet marks them all once it
    /// completes (spec §10.5).
    sequences: Vec<u64>,
    received: u64,
    started: UnixTime,
}

/// One received fragment: its set's key and id, and its content.
pub(crate) struct Piece {
    pub(crate) key: [u8; 32],
    pub(crate) id: u64,
    pub(crate) index: u64,
    pub(crate) count: u64,
    pub(crate) data: Vec<u8>,
}

/// What one fragment does to its set.
pub(crate) enum Absorb {
    /// The set is not complete yet.
    Incomplete,
    /// The set already holds this index: ignored (spec §11.5).
    Duplicate,
    /// The fragment completes the set; the reassembled message is valid.
    Complete(SignalMessage),
}

/// Fragment sets in progress (spec §11.5).
#[derive(Default)]
pub(crate) struct Reassembler {
    sets: Vec<FragmentSet>,
}

impl Reassembler {
    /// Drops sets older than [`FRAGMENT_TIMEOUT`].
    pub(crate) fn expire(&mut self, now: UnixTime) {
        self.sets.retain(|s| now.saturating_sub(s.started) < FRAGMENT_TIMEOUT);
    }

    /// Drops the sets of a retired sender key (spec §11.5).
    pub(crate) fn drop_key(&mut self, key: &[u8; 32]) {
        self.sets.retain(|s| &s.key != key);
    }

    /// Drops every set.
    pub(crate) fn clear(&mut self) {
        self.sets.clear();
    }

    /// Checks a fragment without changing anything (spec §11.5): rejects
    /// `index ≥ count`, a `count` that differs within its set, and a
    /// reassembled message that is invalid or itself a `fragment`, `hello` or
    /// `handover`. `now` excludes sets that [`Reassembler::expire`] would drop.
    pub(crate) fn check(&self, piece: &Piece, now: UnixTime) -> Result<Absorb, OpenError> {
        let Piece { key, id, index, count, data } = piece;
        let (id, index, count) = (*id, *index, *count);
        if index >= count {
            return Err(OpenError::Fragment);
        }
        let set = self.sets.iter().find(|s| s.key == *key && s.id == id && now.saturating_sub(s.started) < FRAGMENT_TIMEOUT);
        let Some(set) = set else {
            // count ≥ 2 is guaranteed by SignalMessage::decode: one fragment
            // never completes a new set.
            return Ok(Absorb::Incomplete);
        };
        if set.count != count {
            return Err(OpenError::Fragment);
        }
        let Some(slot) = set.chunks.get(index as usize) else {
            return Err(OpenError::Fragment);
        };
        if slot.is_some() {
            return Ok(Absorb::Duplicate);
        }
        if set.received + 1 < set.count {
            return Ok(Absorb::Incomplete);
        }
        let mut whole = Vec::new();
        for (i, chunk) in set.chunks.iter().enumerate() {
            match chunk {
                Some(c) => whole.extend_from_slice(c),
                None if i as u64 == index => whole.extend_from_slice(data),
                None => return Err(OpenError::Fragment),
            }
        }
        let message = SignalMessage::decode(&whole).map_err(|_| OpenError::BadPlaintext)?;
        if matches!(message, SignalMessage::Fragment { .. } | SignalMessage::Hello { .. } | SignalMessage::Handover) {
            return Err(OpenError::Fragment);
        }
        Ok(Absorb::Complete(message))
    }

    /// Applies a fragment that [`Reassembler::check`] accepted with
    /// `outcome`, carried by the envelope with `sequence`. Returns the
    /// reassembled message when the set completes, with the sequence numbers
    /// of all its fragments.
    pub(crate) fn commit(&mut self, piece: Piece, outcome: Absorb, now: UnixTime, sequence: u64) -> Option<(SignalMessage, Vec<u64>)> {
        let Piece { key, id, index, count, data } = piece;
        match outcome {
            Absorb::Duplicate => None,
            Absorb::Complete(message) => {
                let mut sequences = vec![sequence];
                if let Some(pos) = self.sets.iter().position(|s| s.key == key && s.id == id) {
                    sequences.extend(self.sets.remove(pos).sequences);
                }
                Some((message, sequences))
            }
            Absorb::Incomplete => {
                let pos = match self.sets.iter().position(|s| s.key == key && s.id == id) {
                    Some(pos) => pos,
                    None => {
                        if self.sets.len() == MAX_PENDING_SETS {
                            self.sets.remove(0);
                        }
                        // count ≤ 16 is guaranteed by SignalMessage::decode.
                        self.sets.push(FragmentSet {
                            key,
                            id,
                            count,
                            chunks: vec![None; count as usize],
                            sequences: Vec::new(),
                            received: 0,
                            started: now,
                        });
                        self.sets.len() - 1
                    }
                };
                let set = &mut self.sets[pos];
                if let Some(slot) = set.chunks.get_mut(index as usize)
                    && slot.is_none()
                {
                    *slot = Some(data);
                    set.sequences.push(sequence);
                    set.received += 1;
                }
                None
            }
        }
    }

    /// Incomplete sets held.
    #[cfg(test)]
    pub(crate) fn pending(&self) -> usize {
        self.sets.len()
    }
}

/// The number of fragments needed for an `m_len`-byte message sent with
/// fragment id `id` in envelopes of at most `max_plaintext` bytes of
/// plaintext, or `None` above 16 (spec §11.5).
pub(crate) fn fragment_count(m_len: usize, id: u64, max_plaintext: usize) -> Option<usize> {
    let count = m_len.div_ceil(fragment_capacity(id, max_plaintext)?);
    (count as u64 <= MAX_FRAGMENTS).then_some(count)
}

/// Bytes of the message one fragment with id `id` can carry in an envelope
/// of at most `max_plaintext` bytes of plaintext.
fn fragment_capacity(id: u64, max_plaintext: usize) -> Option<usize> {
    // Encoded fragment with empty data and empty padding, plus two bytes
    // for the 3-byte head of a 256..=65535-byte chunk (not 1). A smaller
    // chunk has a shorter head, so it fits all the more.
    let overhead =
        SignalMessage::Fragment { id, index: MAX_FRAGMENTS - 1, count: MAX_FRAGMENTS, data: Vec::new() }.encode_with_padding(0).len() + 2;
    max_plaintext.checked_sub(overhead).filter(|&c| c > 0)
}

/// Largest encoded message that fragments into at most 16 envelopes with
/// fragment id `id` at the maximum ciphertext (spec §11.5).
pub fn max_fragmented_len(id: u64) -> usize {
    fragment_capacity(id, MAX_PLAINTEXT).unwrap_or(0) * MAX_FRAGMENTS as usize
}
