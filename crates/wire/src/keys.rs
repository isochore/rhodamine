//! Signing keys of this node.

use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use ed25519_dalek::{Signature, SignatureError, Signer, SigningKey};
use lattice::proto::{PublicKey, PublicKeys, Usage};
use rustls::SignatureScheme;
use rustls::pki_types::PrivatePkcs8KeyDer;

use crate::sync::lock;
use crate::tls::provider;

/// The time between the arrival of a new key at this node and its first use. The other nodes get
/// the key in this time.
const PROPAGATION: Duration = Duration::from_secs(10);

/// DER of a PKCS #8 private key with an Ed25519 seed, before the seed.
const PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// Rotation interval, and validity after the rotation.
#[derive(Clone, Copy, Debug)]
pub struct Lifetime {
    pub rotation: Duration,
    pub validity: Duration,
}

/// A private key in the provider of TLS, which needs half the time of `ed25519_dalek`.
pub struct PrivateKey(pub Arc<dyn rustls::sign::SigningKey>);

impl PrivateKey {
    fn new(seed: [u8; 32]) -> io::Result<Self> {
        let key = PrivatePkcs8KeyDer::from([&PKCS8_PREFIX[..], &seed].concat());
        let key = provider().key_provider.load_private_key(key.into());
        Ok(Self(key.map_err(io::Error::other)?))
    }
}

impl Signer<Signature> for PrivateKey {
    fn try_sign(&self, message: &[u8]) -> Result<Signature, SignatureError> {
        let signature = self
            .0
            .choose_scheme(&[SignatureScheme::ED25519])
            .and_then(|signer| signer.sign(message).ok())
            .ok_or_else(SignatureError::new)?;
        Signature::from_slice(&signature)
    }
}

/// One key.
pub struct NodeKey {
    pub signing: PrivateKey,
    pub public: PublicKey,
    created: Instant,
}

impl NodeKey {
    fn new(usage: Usage, lifetime: Lifetime) -> io::Result<Self> {
        let now = now_ms();
        let seed = random()?;
        let valid = lifetime.rotation + lifetime.validity;
        let public = PublicKey {
            node: String::new(),
            usage: usage.into(),
            // Keys do not survive a restart, and the time makes the epoch unique.
            epoch: (now / 1000) as u32,
            key: SigningKey::from_bytes(&seed)
                .verifying_key()
                .to_bytes()
                .to_vec(),
            not_before_unix_ms: now,
            not_after_unix_ms: now.saturating_add_unsigned(valid.as_millis() as u64),
            proof: Vec::new(),
        };
        Ok(Self {
            signing: PrivateKey::new(seed)?,
            public,
            created: Instant::now(),
        })
    }

    /// The public key with the proof that `node` has the private key.
    fn report(&self, node: &str) -> PublicKey {
        let mut key = self.public.clone();
        let mut message = b"rhodamine/node-key/v1\0".to_vec();
        message.push(key.usage as u8);
        message.extend(key.epoch.to_be_bytes());
        message.extend(node.as_bytes());
        key.proof = self.signing.sign(&message).to_bytes().to_vec();
        key
    }
}

/// The current key for one usage, and the next key while the other nodes do not have it.
struct Slot {
    lifetime: Lifetime,
    usage: Usage,
    current: ArcSwap<NodeKey>,
    next: Mutex<Option<(Arc<NodeKey>, Option<Instant>)>>,
}

impl Slot {
    fn new(usage: Usage, lifetime: Lifetime) -> io::Result<Self> {
        let current = ArcSwap::from_pointee(NodeKey::new(usage, lifetime)?);
        Ok(Self {
            lifetime,
            usage,
            current,
            next: Mutex::new(None),
        })
    }

    /// Reports whether a new key exists that the controller must get.
    fn rotate(&self, now: Instant, known: &impl Fn(&PublicKey) -> bool) -> io::Result<bool> {
        let mut next = lock(&self.next);
        match &mut *next {
            None if now.duration_since(self.current.load().created) >= self.lifetime.rotation => {
                *next = Some((Arc::new(NodeKey::new(self.usage, self.lifetime)?), None));
                return Ok(true);
            }
            None => {}
            Some((key, None)) if !known(&key.public) => {}
            Some((_, seen @ None)) => *seen = Some(now),
            Some((key, Some(seen))) if now.duration_since(*seen) >= PROPAGATION => {
                self.current.store(key.clone());
                *next = None;
            }
            Some(_) => {}
        }
        Ok(false)
    }
}

/// The live key and the storage key.
pub struct Keys {
    live: Slot,
    stored: Slot,
}

impl Keys {
    /// Makes the first keys.
    pub fn new(live: Lifetime, stored: Lifetime) -> io::Result<Self> {
        Ok(Self {
            live: Slot::new(Usage::Live, live)?,
            stored: Slot::new(Usage::Stored, stored)?,
        })
    }

    /// The key that signs now.
    pub fn current(&self, usage: Usage) -> Arc<NodeKey> {
        match usage {
            Usage::Stored => self.stored.current.load_full(),
            Usage::Live | Usage::Response => self.live.current.load_full(),
        }
    }

    /// All public keys of `node`, for the controller.
    pub fn public(&self, node: &str) -> PublicKeys {
        let keys = [&self.live, &self.stored].into_iter().flat_map(|slot| {
            let next = lock(&slot.next).as_ref().map(|(key, _)| key.report(node));
            std::iter::once(slot.current.load().report(node)).chain(next)
        });
        PublicKeys {
            keys: keys.collect(),
        }
    }

    /// Makes new keys when the current keys are old, and uses them when `known` accepts them. The
    /// current key thus stays in use while the controller is not available. Reports whether the
    /// controller must get a new key.
    pub fn rotate(&self, now: Instant, known: impl Fn(&PublicKey) -> bool) -> io::Result<bool> {
        Ok(self.live.rotate(now, &known)? | self.stored.rotate(now, &known)?)
    }
}

/// Returns random bytes.
pub fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(io::Error::other)?;
    Ok(bytes)
}

/// The wall clock in milliseconds.
pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;

    const VECTORS: &str = include_str!("../../../test/vectors/node_key.json");

    #[test]
    fn report_proves_the_private_key() {
        let vectors: Vec<Value> = serde_json::from_str(VECTORS).unwrap();
        assert_eq!(vectors.len(), 3);
        for vector in &vectors {
            let text = |name: &str| vector[name].as_str().unwrap();
            let bytes = |name| -> Vec<u8> {
                let hex = text(name).as_bytes().chunks(2);
                hex.map(|b| u8::from_str_radix(str::from_utf8(b).unwrap(), 16).unwrap())
                    .collect()
            };
            let usage = Usage::from_str_name(&format!("USAGE_{}", text("usage"))).unwrap();
            let hour = Duration::from_secs(3600);
            let life = Lifetime {
                rotation: hour,
                validity: hour,
            };
            let mut key = NodeKey::new(usage, life).unwrap();
            key.signing = PrivateKey::new(bytes("seed").try_into().unwrap()).unwrap();
            key.public.epoch = vector["epoch"].as_u64().unwrap() as u32;
            assert_eq!(key.report(text("node")).proof, bytes("proof"), "{vector}");
        }
    }

    #[test]
    fn rotation_waits_for_distribution() {
        let hour = Duration::from_secs(3600);
        let keys = Keys::new(
            Lifetime {
                rotation: hour,
                validity: hour,
            },
            Lifetime {
                rotation: 24 * hour,
                validity: hour,
            },
        )
        .unwrap();
        let first = keys.current(Usage::Live).public.key.clone();
        let start = Instant::now();
        let current = || keys.current(Usage::Live).public.key.clone();

        assert!(!keys.rotate(start, |_| true).unwrap());
        assert!(keys.rotate(start + hour, |_| false).unwrap());
        assert_eq!(keys.public("node-a").keys.len(), 3);
        // The controller is not available: the old key stays.
        assert!(!keys.rotate(start + 3 * hour, |_| false).unwrap());
        assert_eq!(current(), first);
        // The key came back, but the other nodes need time.
        assert!(!keys.rotate(start + 3 * hour, |_| true).unwrap());
        assert_eq!(current(), first);
        assert!(
            !keys
                .rotate(start + 3 * hour + PROPAGATION, |_| true)
                .unwrap()
        );
        assert_ne!(current(), first);
        assert_eq!(keys.public("node-a").keys.len(), 2);
    }
}
