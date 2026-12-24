//! Request leases of `ContextLeaseScope`, with the high-water mark of RFC section 2.4.

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex, Weak};

use lattice::Label;

use crate::config::Store;
use crate::keys::random;
use crate::sync::lock;

/// The header that carries a lease between the proxy and the application.
pub const LEASE_HEADER: &str = "x-laminar-lease";

type Id = [u8; 16];

struct Entry {
    label: Label,
    clamp: Label,
    /// The lease, until its request ends.
    open: Weak<Lease>,
}

/// The leases of one pod. A lease of a different pod is thus not valid.
#[derive(Default)]
pub struct Leases(Mutex<HashMap<Id, Entry>>);

/// A lease. It stays active, and gets the labels of other leases, until the last holder drops it.
pub struct Lease {
    leases: Arc<Leases>,
    id: Id,
}

impl Leases {
    /// Starts a lease. It gets the label of its request with [`Lease::join`].
    pub fn start(self: &Arc<Self>, store: &Store) -> io::Result<Arc<Lease>> {
        let id = random()?;
        let lease = Arc::new(Lease {
            leases: self.clone(),
            id,
        });
        let mut active = lock(&self.0);
        let clamp = active
            .values()
            .fold(Label::BOTTOM, |clamp, other| store.join(clamp, other.label));
        active.insert(
            id,
            Entry {
                label: Label::BOTTOM,
                clamp,
                open: Arc::downgrade(&lease),
            },
        );
        Ok(lease)
    }

    /// Finds the lease that an application sent, if its request did not end.
    pub fn find(&self, value: &[u8]) -> Option<Arc<Lease>> {
        let id = u128::from_str_radix(std::str::from_utf8(value).ok()?, 16)
            .ok()?
            .to_be_bytes();
        lock(&self.0).get(&id)?.open.upgrade()
    }
}

impl Lease {
    /// The value of [`LEASE_HEADER`].
    pub fn header(&self) -> String {
        format!("{:032x}", u128::from_be_bytes(self.id))
    }

    /// The label of data that the lease sends. With `strict`, it includes the high-water mark.
    pub fn label(&self, store: &Store, strict: bool) -> io::Result<Label> {
        let active = lock(&self.leases.0);
        let entry = active.get(&self.id).ok_or(io::ErrorKind::NotFound)?;
        let label = store.carry(entry.label);
        let joined = store.join(label, entry.clamp);
        if !strict || joined == label {
            return Ok(label);
        }
        Ok(Label {
            flags: joined.flags | Label::CLAMPED,
            ..joined
        })
    }

    /// Joins the label of data that the lease receives.
    pub fn join(&self, store: &Store, label: Label) {
        let mut active = lock(&self.leases.0);
        for (id, entry) in active.iter_mut() {
            let part = if *id == self.id {
                &mut entry.label
            } else {
                &mut entry.clamp
            };
            *part = store.join(*part, label);
        }
    }

    /// Ends the request. The application cannot use the lease for new requests.
    pub fn close(&self) {
        if let Some(entry) = lock(&self.leases.0).get_mut(&self.id) {
            entry.open = Weak::new();
        }
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        lock(&self.leases.0).remove(&self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOW: Label = Label {
        integrity: 0,
        ..Label::BOTTOM
    };
    const SECRET: Label = Label {
        secrecy: 192,
        ..Label::BOTTOM
    };

    #[test]
    fn overlap_clamps_both_leases_and_stays() {
        let (leases, store) = (Arc::<Leases>::default(), &Store::default());
        let a = leases.start(store).unwrap();
        let b = leases.start(store).unwrap();
        b.join(store, SECRET);
        assert_eq!(
            a.label(store, true).unwrap(),
            Label {
                flags: Label::CLAMPED,
                ..SECRET
            }
        );
        assert_eq!(a.label(store, false).unwrap(), Label::BOTTOM);
        assert_eq!(b.label(store, true).unwrap(), SECRET);

        // A label that rises during the overlap reaches the other lease.
        b.join(store, LOW);
        assert_eq!(a.label(store, true).unwrap().integrity, 0);

        // The clamp stays after the other lease ends, and a new lease does not get it.
        drop(b);
        assert_eq!(a.label(store, true).unwrap().secrecy, 192);
        let c = leases.start(store).unwrap();
        assert_eq!(c.label(store, true).unwrap(), Label::BOTTOM);
    }

    #[test]
    fn closed_lease_gets_labels_but_no_new_requests() {
        let (leases, store) = (Arc::<Leases>::default(), &Store::default());
        let a = leases.start(store).unwrap();
        let header = a.header();
        assert_eq!(header.len(), 32);
        let upload = leases.find(header.as_bytes()).unwrap();
        a.close();
        drop(a);
        assert!(leases.find(header.as_bytes()).is_none());
        let b = leases.start(store).unwrap();
        b.join(store, SECRET);
        assert_eq!(upload.label(store, true).unwrap().secrecy, 192);

        // The table has no entry for a lease without holders, and rejects values that are not leases.
        drop(upload);
        assert_eq!(lock(&leases.0).len(), 1);
        for value in ["", "zz", "+1", &"f".repeat(33)] {
            assert!(leases.find(value.as_bytes()).is_none(), "{value}");
        }
    }
}
