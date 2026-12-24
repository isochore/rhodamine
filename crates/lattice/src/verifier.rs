use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::String,
};
use core::fmt;

use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::{
    Label,
    envelope::signed_bytes,
    proto::{Dictionary, FlowEnvelope, PublicKey, Usage},
};

/// The permitted clock difference between the signer and the verifier of a live
/// envelope, in milliseconds.
pub const CLOCK_SKEW_MS: i64 = 5_000;

/// The reason for the rejection of an envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VerifyError {
    /// A field is missing or has a wrong form.
    Malformed,
    /// No key exists for the node, the usage, and the epoch.
    UnknownKey,
    /// The verification time of the key ended.
    KeyExpired,
    /// The envelope belongs to a different message.
    Binding,
    /// The signature is not correct.
    Signature,
    /// The clock difference is too large.
    Clock,
    /// The label uses a dictionary epoch that is not the current or the previous one.
    DictionaryEpoch,
    /// The nonce was used before.
    Replay,
    /// The nonce cache has no space.
    ReplayCacheFull,
}

impl VerifyError {
    /// Returns the name of the reason for metrics and events.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::UnknownKey => "unknown_key",
            Self::KeyExpired => "key_expired",
            Self::Binding => "binding",
            Self::Signature => "signature",
            Self::Clock => "clock",
            Self::DictionaryEpoch => "dictionary_epoch",
            Self::Replay => "replay",
            Self::ReplayCacheFull => "replay_cache_full",
        }
    }
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "envelope rejected: {}", self.as_str())
    }
}

impl core::error::Error for VerifyError {}

/// A key or a dictionary is not valid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// The key is not a usable Ed25519 public key, or its usage is not LIVE or STORED.
    PublicKey,
    /// A compartment has a bit above 63.
    Dictionary,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::PublicKey => "public key is not valid",
            Self::Dictionary => "compartment bit is out of range",
        })
    }
}

impl core::error::Error for ConfigError {}

struct Key {
    public: VerifyingKey,
    not_before: i64,
    not_after: i64,
}

/// Identifies one use of a live envelope. It includes the node, so that one node
/// cannot use up the nonce of another.
pub type ReplayId = [u8; 16];

/// Verifies envelopes with the keys of all nodes.
#[derive(Default)]
pub struct Verifier {
    keys: BTreeMap<String, BTreeMap<(i32, u32), Key>>,
    dictionary: Translation,
}

impl Verifier {
    /// Adds or replaces the key of a node for one usage and epoch.
    pub fn set_key(&mut self, key: &PublicKey) -> Result<(), ConfigError> {
        let public = <&[u8; 32]>::try_from(&*key.key)
            .ok()
            .and_then(|b| VerifyingKey::from_bytes(b).ok())
            .filter(|k| !k.is_weak() && matches!(key.usage(), Usage::Live | Usage::Stored))
            .ok_or(ConfigError::PublicKey)?;
        self.keys.entry(key.node.clone()).or_default().insert(
            (key.usage, key.epoch),
            Key {
                public,
                not_before: key.not_before_unix_ms,
                not_after: key.not_after_unix_ms,
            },
        );
        Ok(())
    }

    /// Removes a key.
    pub fn remove_key(&mut self, node: &str, usage: Usage, epoch: u32) {
        if let Some(keys) = self.keys.get_mut(node) {
            keys.remove(&(usage as i32, epoch));
            if keys.is_empty() {
                self.keys.remove(node);
            }
        }
    }

    /// Sets the dictionary that labels of verified envelopes use.
    pub fn set_dictionary(&mut self, dictionary: &Dictionary) -> Result<(), ConfigError> {
        self.dictionary = Translation::new(dictionary)?;
        Ok(())
    }

    /// Changes a label that came without an envelope to the current dictionary epoch.
    pub fn translate(&self, label: Label) -> Result<Label, VerifyError> {
        self.dictionary.translate(label)
    }

    /// Checks an envelope against the binding of the message that carried it, and
    /// returns the label in the current dictionary epoch. For a live envelope it
    /// calls `record`, which must reject an ID that it saw before, for example
    /// with [`NonceCache::insert`].
    pub fn verify(
        &self,
        envelope: &FlowEnvelope,
        binding: &[u8; 32],
        now_ms: i64,
        record: impl FnOnce(ReplayId) -> Result<(), VerifyError>,
    ) -> Result<Label, VerifyError> {
        let label = self.check(envelope, binding, now_ms, |key, message| {
            verify_strict(key, message, &envelope.signature)
        })?;
        if envelope.usage() != Usage::Stored {
            record(replay_id(envelope))?;
        }
        Ok(label)
    }

    /// Does the checks of [`Self::verify`] for an envelope from a channel that authenticates its
    /// peer and does not repeat data. `authentic` gets the signed bytes, and takes the place of the
    /// check of the signature.
    pub fn verify_in_channel(
        &self,
        envelope: &FlowEnvelope,
        binding: &[u8; 32],
        now_ms: i64,
        authentic: impl FnOnce(&[u8]) -> bool,
    ) -> Result<Label, VerifyError> {
        self.check(envelope, binding, now_ms, |_, message| authentic(message))
    }

    fn check(
        &self,
        envelope: &FlowEnvelope,
        binding: &[u8; 32],
        now_ms: i64,
        authentic: impl FnOnce(&VerifyingKey, &[u8]) -> bool,
    ) -> Result<Label, VerifyError> {
        let message = signed_bytes(envelope)?;
        let stored = envelope.usage() == Usage::Stored;
        let usage = if stored { Usage::Stored } else { Usage::Live };
        let key = self
            .keys
            .get(&envelope.attesting_node_id)
            .and_then(|keys| keys.get(&(usage as i32, envelope.key_epoch)))
            .ok_or(VerifyError::UnknownKey)?;
        if now_ms > key.not_after {
            return Err(VerifyError::KeyExpired);
        }
        if envelope.binding_sha256 != binding {
            return Err(VerifyError::Binding);
        }
        if !authentic(&key.public, &message) {
            return Err(VerifyError::Signature);
        }
        let issued = envelope.issued_at_unix_ms;
        if issued > now_ms + CLOCK_SKEW_MS
            || issued < key.not_before.saturating_sub(CLOCK_SKEW_MS)
            || !stored && issued < now_ms - CLOCK_SKEW_MS
        {
            return Err(VerifyError::Clock);
        }
        let label = <[u8; 16]>::try_from(&*envelope.label).map_err(|_| VerifyError::Malformed)?;
        self.translate(Label::from_bytes(label))
    }
}

/// Verifies an Ed25519 signature with the rules of `VerifyStrict` in Go: the key and the commitment
/// cannot have a small order.
#[must_use]
pub fn verify_strict(key: &VerifyingKey, message: &[u8], signature: &[u8]) -> bool {
    Signature::from_slice(signature).is_ok_and(|s| {
        !key.is_weak() && !is_small_order(*s.r_bytes()) && key.verify(message, &s).is_ok()
    })
}

/// Reports whether `point` is the encoding of a point of small order. `verify` accepts only
/// canonical encodings of the commitment, so this does not need the slow decompression of
/// `VerifyingKey::verify_strict`.
fn is_small_order(mut point: [u8; 32]) -> bool {
    /// The y coordinates of the 8 points.
    const Y: [&[u8; 32]; 5] = [
        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        b"\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        b"\x26\xe8\x95\x8f\xc2\xb2\x27\xb0\x45\xc3\xf4\x89\xf2\xef\x98\xf0\xd5\xdf\xac\x05\xd3\xc6\x33\x39\xb1\x38\x02\x88\x6d\x53\xfc\x05",
        b"\xc7\x17\x6a\x70\x3d\x4d\xd8\x4f\xba\x3c\x0b\x76\x0d\x10\x67\x0f\x2a\x20\x53\xfa\x2c\x39\xcc\xc6\x4e\xc7\xfd\x77\x92\xac\x03\x7a",
        b"\xec\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\x7f",
    ];
    // The sign of x does not change the order.
    point[31] &= 0x7f;
    Y.contains(&&point)
}

fn replay_id(envelope: &FlowEnvelope) -> ReplayId {
    let digest = Sha256::new()
        .chain_update(&envelope.attesting_node_id)
        .chain_update(&envelope.nonce)
        .finalize();
    let mut id = ReplayId::default();
    id.copy_from_slice(&digest[..16]);
    id
}

/// The bits that each bit of the previous epoch becomes.
#[derive(Default)]
struct Translation {
    epoch: u32,
    previous: Option<(u8, [u64; 64])>,
}

impl Translation {
    fn new(dictionary: &Dictionary) -> Result<Self, ConfigError> {
        let mut bits = dictionary
            .bits
            .values()
            .chain(dictionary.previous_bits.values());
        if bits.any(|&bit| bit > 63) {
            return Err(ConfigError::Dictionary);
        }
        let mut moves = [0; 64];
        for (name, &bit) in &dictionary.previous_bits {
            if let Some(current) = dictionary.bits.get(name) {
                moves[bit as usize] |= 1 << current;
            }
        }
        // A bit without a current name stays, so that a label never becomes weaker.
        for (bit, target) in moves.iter_mut().enumerate() {
            if *target == 0 {
                *target = 1 << bit;
            }
        }
        Ok(Self {
            epoch: dictionary.epoch,
            previous: (dictionary.previous_epoch != 0)
                .then_some((dictionary.previous_epoch as u8, moves)),
        })
    }

    /// Changes a label to the current epoch. A label carries only 8 bits of its
    /// epoch, so if both epochs match, the result has the bits of both.
    fn translate(&self, label: Label) -> Result<Label, VerifyError> {
        let current = (label.epoch() == self.epoch as u8).then_some(label.compartments);
        let previous = self
            .previous
            .as_ref()
            .filter(|(epoch, _)| *epoch == label.epoch())
            .map(|(_, moves)| {
                (0..64)
                    .filter(|bit| label.compartments >> bit & 1 == 1)
                    .fold(0, |all, bit| all | moves[bit])
            });
        if current.is_none() && previous.is_none() {
            return Err(VerifyError::DictionaryEpoch);
        }
        Ok(Label {
            compartments: current.unwrap_or(0) | previous.unwrap_or(0),
            ..label
        }
        .with_epoch(self.epoch))
    }
}

/// Keeps the ID of each live envelope for at least one window and at most two.
/// An envelope is valid for less than one window after its first use.
pub struct NonceCache {
    capacity: usize,
    start_ms: i64,
    current: BTreeSet<ReplayId>,
    previous: BTreeSet<ReplayId>,
}

impl NonceCache {
    const WINDOW_MS: i64 = 2 * CLOCK_SKEW_MS + 1;

    /// Returns a cache that rejects all envelopes while it has `capacity` entries.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            start_ms: 0,
            current: BTreeSet::new(),
            previous: BTreeSet::new(),
        }
    }

    /// Records an ID, or rejects it if the cache has it.
    pub fn insert(&mut self, id: ReplayId, now_ms: i64) -> Result<(), VerifyError> {
        // If the clock moves back, the entries stay for a new window. Otherwise the
        // cache does not rotate until the clock passes the old start, and it fills up.
        self.start_ms = self.start_ms.min(now_ms);
        let age = now_ms - self.start_ms;
        if age >= Self::WINDOW_MS {
            self.previous = core::mem::take(&mut self.current);
            if age >= 2 * Self::WINDOW_MS {
                self.previous.clear();
            }
            self.start_ms = now_ms;
        }
        if self.current.contains(&id) || self.previous.contains(&id) {
            return Err(VerifyError::Replay);
        }
        if self.current.len() + self.previous.len() >= self.capacity {
            return Err(VerifyError::ReplayCacheFull);
        }
        self.current.insert(id);
        Ok(())
    }
}
