use core::fmt;

use sha2::{Digest, Sha256};

use crate::proto;

/// An element of the lattice, with the metadata of its emission.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Label {
    /// Secrecy tier. A higher number is more secret.
    pub secrecy: u8,
    /// Integrity tier. A lower number is less trusted.
    pub integrity: u8,
    /// Metadata of one emission. It is not part of the lattice.
    pub flags: u16,
    /// Bloom filter of the sources.
    pub lineage: u32,
    /// Secrecy compartments, one bit for each.
    pub compartments: u64,
}

impl Label {
    /// The label of a subject that received no data.
    pub const BOTTOM: Self = Self {
        secrecy: 0,
        integrity: u8::MAX,
        flags: 0,
        lineage: 0,
        compartments: 0,
    };
    /// An attested declassifier emitted the label.
    pub const DECLASSIFIED: u16 = 1 << 1;
    /// A lease label was raised to its high-water mark.
    pub const CLAMPED: u16 = 1 << 2;

    const RESERVED: u16 = 1 << 0;

    /// Returns the least upper bound of both labels.
    #[must_use]
    pub fn join(self, other: Self) -> Self {
        Self {
            secrecy: self.secrecy.max(other.secrecy),
            integrity: self.integrity.min(other.integrity),
            flags: (self.flags | other.flags) & Self::CLAMPED,
            lineage: self.lineage | other.lineage,
            compartments: self.compartments | other.compartments,
        }
    }

    /// Reports whether a sink with this guard accepts the label.
    #[must_use]
    pub fn satisfies(self, guard: Guard) -> bool {
        self.secrecy <= guard.max_secrecy
            && self.integrity >= guard.min_integrity
            && self.compartments & !guard.allowed_compartments == 0
    }

    /// Returns the label with the epoch of the dictionary that names its compartments.
    #[must_use]
    pub fn with_epoch(self, epoch: u32) -> Self {
        Self {
            flags: self.flags & 0xff | (epoch as u16) << 8,
            ..self
        }
    }

    pub(crate) fn epoch(self) -> u8 {
        (self.flags >> 8) as u8
    }

    /// Returns the wire form.
    #[must_use]
    pub fn to_bytes(self) -> [u8; 16] {
        let mut b = [0; 16];
        b[0] = self.secrecy;
        b[1] = self.integrity;
        b[2..4].copy_from_slice(&(self.flags & !Self::RESERVED).to_be_bytes());
        b[4..8].copy_from_slice(&self.lineage.to_be_bytes());
        b[8..].copy_from_slice(&self.compartments.to_be_bytes());
        b
    }

    /// Reads the wire form.
    #[must_use]
    pub fn from_bytes(b: [u8; 16]) -> Self {
        let word = u128::from_be_bytes(b);
        Self {
            secrecy: b[0],
            integrity: b[1],
            flags: (word >> 96) as u16 & !Self::RESERVED,
            lineage: (word >> 64) as u32,
            compartments: word as u64,
        }
    }
}

/// Returns the two Bloom filter bits of a source.
#[must_use]
pub fn lineage(source: &str) -> u32 {
    let digest = Sha256::digest(source);
    let first = digest[0] % 32;
    let second = (first + 1 + digest[1] % 31) % 32;
    1 << first | 1 << second
}

/// The upper bound of a sink.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Guard {
    /// Highest permitted secrecy tier.
    pub max_secrecy: u8,
    /// Lowest permitted integrity tier.
    pub min_integrity: u8,
    /// Permitted compartments.
    pub allowed_compartments: u64,
}

impl Guard {
    /// The guard that accepts all labels.
    pub const UNGUARDED: Self = Self {
        max_secrecy: u8::MAX,
        min_integrity: 0,
        allowed_compartments: u64::MAX,
    };

    /// Returns the guard that accepts a label only if both guards accept it.
    #[must_use]
    pub fn meet(self, other: Self) -> Self {
        Self {
            max_secrecy: self.max_secrecy.min(other.max_secrecy),
            min_integrity: self.min_integrity.max(other.min_integrity),
            allowed_compartments: self.allowed_compartments & other.allowed_compartments,
        }
    }
}

/// A limit on declassification. A binding, a grant, and the request of a
/// declassifier each have one, and their meet is the effective transform.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Transform {
    /// Lowest secrecy tier of the output.
    pub min_secrecy: u8,
    /// Highest integrity tier of the output.
    pub max_integrity: u8,
    /// Compartments that can be removed.
    pub removable: u64,
}

impl Transform {
    /// The transform without limits.
    pub const ANY: Self = Self {
        min_secrecy: 0,
        max_integrity: u8::MAX,
        removable: u64::MAX,
    };

    /// Returns the transform that both transforms permit.
    #[must_use]
    pub fn meet(self, other: Self) -> Self {
        Self {
            min_secrecy: self.min_secrecy.max(other.min_secrecy),
            max_integrity: self.max_integrity.min(other.max_integrity),
            removable: self.removable & other.removable,
        }
    }
}

/// Returns the label of the output of a declassifier that received `input`.
#[must_use]
pub fn declassify(input: Label, transform: Transform) -> Label {
    Label {
        secrecy: input.secrecy.min(transform.min_secrecy),
        integrity: input.integrity.max(transform.max_integrity),
        flags: input.flags & Label::CLAMPED | Label::DECLASSIFIED,
        lineage: input.lineage,
        compartments: input.compartments & !transform.removable,
    }
}

/// A tier or a flag word in a message is too large.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutOfRange;

impl fmt::Display for OutOfRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("label field is out of range")
    }
}

impl core::error::Error for OutOfRange {}

fn narrow<T: TryFrom<u32>>(value: u32) -> Result<T, OutOfRange> {
    value.try_into().map_err(|_| OutOfRange)
}

impl From<Label> for proto::Label {
    fn from(l: Label) -> Self {
        Self {
            secrecy: l.secrecy.into(),
            integrity: l.integrity.into(),
            flags: l.flags.into(),
            lineage: l.lineage,
            compartments: l.compartments,
        }
    }
}

/// An absent label is `Label::BOTTOM`.
impl TryFrom<Option<&proto::Label>> for Label {
    type Error = OutOfRange;

    fn try_from(p: Option<&proto::Label>) -> Result<Self, OutOfRange> {
        p.map_or(Ok(Self::BOTTOM), |p| {
            Ok(Self {
                secrecy: narrow(p.secrecy)?,
                integrity: narrow(p.integrity)?,
                flags: narrow(p.flags)?,
                lineage: p.lineage,
                compartments: p.compartments,
            })
        })
    }
}

impl From<Guard> for proto::Guard {
    fn from(g: Guard) -> Self {
        Self {
            max_secrecy: g.max_secrecy.into(),
            min_integrity: g.min_integrity.into(),
            allowed_compartments: g.allowed_compartments,
        }
    }
}

/// An absent guard is `Guard::UNGUARDED`.
impl TryFrom<Option<&proto::Guard>> for Guard {
    type Error = OutOfRange;

    fn try_from(p: Option<&proto::Guard>) -> Result<Self, OutOfRange> {
        p.map_or(Ok(Self::UNGUARDED), |p| {
            Ok(Self {
                max_secrecy: narrow(p.max_secrecy)?,
                min_integrity: narrow(p.min_integrity)?,
                allowed_compartments: p.allowed_compartments,
            })
        })
    }
}

impl TryFrom<&proto::DeclassifierBinding> for Transform {
    type Error = OutOfRange;

    fn try_from(b: &proto::DeclassifierBinding) -> Result<Self, OutOfRange> {
        Ok(Self {
            min_secrecy: narrow(b.min_secrecy)?,
            max_integrity: narrow(b.max_integrity)?,
            removable: b.removable_compartments,
        })
    }
}
