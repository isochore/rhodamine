//! Replay cache in the shared data of Envoy. Each worker has its own VM, so a
//! cache in the memory of the VM accepts an envelope once for each worker.
//!
//! The cache has a number of shards. The value of a shard is: the window number
//! (i64), the count of IDs from the previous window (u32), and the IDs of 16
//! bytes, first those of the previous window. An ID stays for at least one full
//! window, the same as in `lattice::NonceCache`.

use lattice::{CLOCK_SKEW_MS, ReplayId, VerifyError};

const WINDOW_MS: i64 = 2 * CLOCK_SKEW_MS + 1;
const HEADER: usize = 12;
const ID: usize = size_of::<ReplayId>();
/// The host copies the value of a shard for each request, so a shard is small.
const SHARDS: u16 = 1024;
const SHARD_CAPACITY: usize = 512;

/// Returns the shared data key of the shard for an ID.
#[must_use]
pub fn shard_key(id: &ReplayId) -> String {
    let shard = u16::from_be_bytes([id[0], id[1]]) % SHARDS;
    format!("rhodamine/nonces/{shard}")
}

/// Returns the new value of a shard with the ID, or rejects the ID.
pub fn insert(value: &[u8], id: &ReplayId, now_ms: i64) -> Result<Vec<u8>, VerifyError> {
    let window = now_ms.div_euclid(WINDOW_MS);
    let (previous, current) = read(value, window);
    let has = |bytes: &[u8]| bytes.as_chunks::<ID>().0.contains(id);
    if has(previous) || has(current) {
        return Err(VerifyError::Replay);
    }
    if previous.len() + current.len() >= SHARD_CAPACITY * ID {
        return Err(VerifyError::ReplayCacheFull);
    }
    let count = (previous.len() / ID) as u32;
    Ok([
        &window.to_be_bytes(),
        &count.to_be_bytes()[..],
        previous,
        current,
        id,
    ]
    .concat())
}

/// Splits the IDs of a shard into those of the previous and the current window.
fn read(value: &[u8], window: i64) -> (&[u8], &[u8]) {
    let Some((head, ids)) = value.split_first_chunk::<HEADER>() else {
        return (&[], &[]);
    };
    let [w @ .., c0, c1, c2, c3] = head;
    let count = u32::from_be_bytes([*c0, *c1, *c2, *c3]) as usize;
    let mut stored = [0; 8];
    stored.copy_from_slice(w);
    let split = (count * ID).min(ids.len());
    match window - i64::from_be_bytes(stored) {
        0 => ids.split_at(split),
        1 => (&ids[split..], &[]),
        // The clock moved back, so all IDs stay for the new window and the next one.
        ..0 => (&[], ids),
        _ => (&[], &[]),
    }
}
