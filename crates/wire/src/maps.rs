//! Pinned eBPF maps. The layouts mirror `bpf/abi.h`.

use std::collections::HashSet;
use std::ffi::CString;
use std::io;
use std::marker::PhantomData;
use std::mem::{MaybeUninit, offset_of, size_of};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr::NonNull;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering, fence};

use lattice::{Guard, Label};

use crate::sync::lock;

const BPF_MAP_LOOKUP_ELEM: libc::c_int = 1;
const BPF_MAP_UPDATE_ELEM: libc::c_int = 2;
const BPF_MAP_DELETE_ELEM: libc::c_int = 3;
const BPF_MAP_GET_NEXT_KEY: libc::c_int = 4;
const BPF_OBJ_GET: libc::c_int = 7;
const BPF_PROG_TEST_RUN: libc::c_int = 10;
const BPF_OBJ_GET_INFO_BY_FD: libc::c_int = 15;
const BPF_ANY: u64 = 0;
const BPF_EXIST: u64 = 2;

const READ_ATTEMPTS: usize = 8;

const RULE_KEY_BITS: u32 = 64;
/// The IP protocol number of TCP.
pub const TCP: u8 = libc::IPPROTO_TCP as u8;
/// The IP protocol number of UDP.
pub const UDP: u8 = libc::IPPROTO_UDP as u8;

/// Number of rule indexes in a flow.
pub const RULE_MATCHES: usize = 4;
/// Flag of a rule that sends its traffic through this proxy.
pub const RULE_REDIRECT: u32 = 1 << 0;
/// Flag of a rule that the kernel relaxes when this proxy stops.
pub const RULE_FAIL_OPEN: u32 = 1 << 1;

/// Marks a type that the kernel can fill with any bytes.
///
/// # Safety
/// The type is `repr(C)`, has no implicit padding, and each bit pattern is valid.
pub unsafe trait Pod: Copy + 'static {}

/// `struct addr`: an IPv6 address, or an IPv4 address in the mapped form.
#[repr(C, align(4))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Addr(pub [u8; 16]);

/// `struct label`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RawLabel {
    pub secrecy: u8,
    pub integrity: u8,
    pub flags: u16,
    pub lineage: u32,
    pub compartments: u64,
}

/// `struct limit`.
#[repr(C)]
#[derive(Clone, Copy)]
struct RawLimit {
    secrecy: u8,
    integrity: u8,
    pad: [u8; 2],
    rule: u32,
    denied: u64,
}

/// `struct pod_label`.
#[repr(C)]
#[derive(Clone, Copy)]
struct RawPodLabel {
    all: RawLabel,
    direct: RawLabel,
}

/// The labels that a pod must not get while it can write to a volume with a guard.
#[derive(Clone, Copy, Debug)]
pub struct Limit {
    /// 0 is no limit.
    secrecy: u8,
    integrity: u8,
    denied: u64,
    /// The index of a guard in the policy set.
    pub rule: u32,
}

impl Limit {
    /// Reports whether the pod must not get data with this label.
    pub fn refuses(&self, l: Label) -> bool {
        l.secrecy.checked_add(self.secrecy).is_none()
            || l.integrity < self.integrity
            || l.compartments & self.denied != 0
    }
}

/// The label of a pod.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PodLabel {
    /// The join of all leases and `direct`.
    pub all: Label,
    /// The input that no lease has.
    pub direct: Label,
}

/// `struct guard`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RawGuard {
    pub max_secrecy: u8,
    pub min_integrity: u8,
    pub closed: u8,
    pub pad: [u8; 5],
    pub allowed: u64,
}

/// `struct rule`. The guards have the order of `enum guard_kind`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RawRule {
    pub source: RawLabel,
    pub guards: [RawGuard; 4],
    pub flags: u32,
    pub index: u32,
}

/// `struct rule_key`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RuleKey {
    pub prefixlen: u32,
    pub policy: u32,
    pub port: [u8; 2],
    pub protocol: u8,
    pub pad: u8,
    pub addr: Addr,
}

impl RuleKey {
    /// The key of one address.
    pub fn new(policy: u32, port: u16, protocol: u8, ip: IpAddr) -> Self {
        Self {
            prefixlen: RULE_KEY_BITS + 128,
            policy,
            port: port.to_be_bytes(),
            protocol,
            pad: 0,
            addr: ip.into(),
        }
    }
}

/// `struct fqdn_rule`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FqdnValue {
    pub rule: RawRule,
    pub expires_ns: u64,
}

/// `struct flow_key`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub netns: u64,
    /// The source in the packet.
    pub saddr: Addr,
    pub sport: u16,
    pub dport: u16,
    pub protocol: u8,
    pub pad: [u8; 3],
}

impl FlowKey {
    /// The key of a connection from `source`, as in the packet, to a local port.
    pub fn new(netns: u64, source: SocketAddr, dport: u16, protocol: u8) -> Self {
        Self {
            netns,
            saddr: source.ip().into(),
            sport: source.port(),
            dport,
            protocol,
            pad: [0; 3],
        }
    }
}

/// `struct flow`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Flow {
    pub daddr: Addr,
    pub dport: [u8; 2],
    /// Only eBPF uses this.
    pub accepted: u8,
    pub pad: u8,
    pub policy: u32,
    pub cgroup_id: u64,
    /// The socket that opened the connection. 0 = no flow.
    pub cookie: u64,
    pub rules: [u32; RULE_MATCHES],
}

/// `struct pod`.
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RawPod {
    pub slot: u32,
    pub policy: u32,
    pub flags: u32,
    pub node_netns: u32,
}

/// `struct flow_label_key`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FlowLabelKey {
    /// The socket that opened the connection.
    pub cookie: u64,
    pub direction: u32,
    pub pad: u32,
}

/// `struct flow_label`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlowLabel {
    pub label: RawLabel,
    pub cgroup_id: u64,
}

/// `struct guest_listener`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuestListener {
    pub guest: Addr,
    pub port: u16,
    pub protocol: u8,
    pub pad: u8,
}

/// The direction of data that eBPF labels.
const FROM_PROCESS: u32 = 0;
/// The direction of data that this proxy labels.
const TO_PROCESS: u32 = 1;

impl FlowLabelKey {
    const fn new(cookie: u64, direction: u32) -> Self {
        Self {
            cookie,
            direction,
            pad: 0,
        }
    }
}

/// `struct tcp_ends`. All fields have the alignment 1.
#[repr(C)]
struct TcpEnds {
    saddr: [u8; 16],
    daddr: [u8; 16],
    sport: [u8; 2],
    dport: [u8; 2],
}

// SAFETY: each type is `repr(C)`, consists of integers, and names its padding.
unsafe impl Pod for Addr {}
// SAFETY: as above.
unsafe impl Pod for RawLabel {}
// SAFETY: as above.
unsafe impl Pod for RawRule {}
// SAFETY: as above.
unsafe impl Pod for RuleKey {}
// SAFETY: as above.
unsafe impl Pod for FqdnValue {}
// SAFETY: as above.
unsafe impl Pod for FlowKey {}
// SAFETY: as above.
unsafe impl Pod for Flow {}
// SAFETY: as above.
unsafe impl Pod for GuestListener {}
// SAFETY: as above.
unsafe impl Pod for FlowLabelKey {}
// SAFETY: as above.
unsafe impl Pod for FlowLabel {}
// SAFETY: as above.
unsafe impl Pod for RawPod {}
// SAFETY: as above.
unsafe impl Pod for i32 {}
// SAFETY: as above.
unsafe impl Pod for u32 {}
// SAFETY: as above.
unsafe impl Pod for u64 {}

impl From<IpAddr> for Addr {
    fn from(ip: IpAddr) -> Self {
        Self(match ip {
            IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
            IpAddr::V6(v6) => v6.octets(),
        })
    }
}

impl From<Addr> for IpAddr {
    fn from(addr: Addr) -> Self {
        Ipv6Addr::from(addr.0).to_canonical()
    }
}

/// The kernel does not use the epoch of a label.
impl From<Label> for RawLabel {
    fn from(l: Label) -> Self {
        Self {
            secrecy: l.secrecy,
            integrity: l.integrity,
            flags: l.with_epoch(0).flags,
            lineage: l.lineage,
            compartments: l.compartments,
        }
    }
}

impl From<RawLabel> for Label {
    fn from(l: RawLabel) -> Self {
        Self {
            secrecy: l.secrecy,
            integrity: l.integrity,
            flags: l.flags,
            lineage: l.lineage,
            compartments: l.compartments,
        }
    }
}

impl From<Guard> for RawGuard {
    fn from(g: Guard) -> Self {
        Self {
            max_secrecy: g.max_secrecy,
            min_integrity: g.min_integrity,
            closed: g.closed.into(),
            pad: [0; 5],
            allowed: g.allowed_compartments,
        }
    }
}

impl From<RawGuard> for Guard {
    fn from(g: RawGuard) -> Self {
        Self {
            max_secrecy: g.max_secrecy,
            min_integrity: g.min_integrity,
            allowed_compartments: g.allowed,
            closed: g.closed != 0,
        }
    }
}

/// Calls bpf(2). `attr` must have the layout that `cmd` expects.
unsafe fn bpf<T>(cmd: libc::c_int, attr: &mut T) -> io::Result<libc::c_long> {
    // SAFETY: the caller guarantees the layout, and the size is exact.
    let r = unsafe { libc::syscall(libc::SYS_bpf, cmd, attr as *mut T, size_of::<T>()) };
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

#[repr(C)]
#[derive(Default)]
struct MapInfo {
    kind: u32,
    id: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
}

fn with_path(path: &Path, error: io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("{}: {error}", path.display()))
}

fn open_pin(path: &Path) -> io::Result<OwnedFd> {
    #[repr(C)]
    struct Get {
        path: u64,
        fd: u32,
        flags: u32,
    }
    let name = CString::new(path.as_os_str().as_bytes())?;
    let mut get = Get {
        path: name.as_ptr() as u64,
        fd: 0,
        flags: 0,
    };
    // SAFETY: `get` has the layout of BPF_OBJ_GET, and `name` lives until the call ends.
    let raw = unsafe { bpf(BPF_OBJ_GET, &mut get) }.map_err(|e| with_path(path, e))?;
    // SAFETY: the kernel returned a new file descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(raw as RawFd) })
}

/// The program that finds the client of a connection.
pub struct NodeClient(OwnedFd);

impl NodeClient {
    /// Opens the program that the agent pinned below `pin_path`.
    pub fn open(pin_path: &Path) -> io::Result<Self> {
        open_pin(&pin_path.join("programs/node_client")).map(Self)
    }

    /// Reports whether `client` of a connection to `local` is a process of the node that is not in a
    /// pod. The calling thread must be in the network namespace of the node.
    pub fn matches(&self, local: SocketAddr, client: SocketAddr) -> io::Result<bool> {
        #[repr(C)]
        struct Input {
            ethernet: [u8; 14],
            ends: TcpEnds,
        }
        #[repr(C)]
        #[derive(Default)]
        struct Run {
            fd: u32,
            result: u32,
            input_size: u32,
            output_size: u32,
            input: u64,
            output: u64,
            repeat: u32,
            duration: u32,
        }
        let input = Input {
            ethernet: [0; 14],
            ends: TcpEnds {
                saddr: Addr::from(local.ip()).0,
                daddr: Addr::from(client.ip()).0,
                sport: local.port().to_be_bytes(),
                dport: client.port().to_be_bytes(),
            },
        };
        let mut run = Run {
            fd: self.0.as_raw_fd() as u32,
            input_size: size_of::<Input>() as u32,
            input: &raw const input as u64,
            ..Default::default()
        };
        // SAFETY: `run` has the layout of BPF_PROG_TEST_RUN, and `input` has `input_size` bytes.
        unsafe { bpf(BPF_PROG_TEST_RUN, &mut run) }?;
        Ok(run.result == 1)
    }
}

fn open(path: &Path, key_size: usize, value_size: usize) -> io::Result<(OwnedFd, MapInfo)> {
    #[repr(C)]
    struct Info {
        fd: u32,
        len: u32,
        info: u64,
    }
    let fd = open_pin(path)?;
    let mut info = MapInfo::default();
    let mut query = Info {
        fd: fd.as_raw_fd() as u32,
        len: size_of::<MapInfo>() as u32,
        info: &raw mut info as u64,
    };
    // SAFETY: `query` has the layout of BPF_OBJ_GET_INFO_BY_FD, and `info` has `len` bytes.
    unsafe { bpf(BPF_OBJ_GET_INFO_BY_FD, &mut query) }.map_err(|e| with_path(path, e))?;
    if (info.key_size as usize, info.value_size as usize) != (key_size, value_size) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{}: the map has the key size {} and the value size {}, not {key_size} and {value_size}",
                path.display(),
                info.key_size,
                info.value_size
            ),
        ));
    }
    Ok((fd, info))
}

#[repr(C)]
struct Element {
    fd: u32,
    pad: u32,
    key: u64,
    value: u64,
    flags: u64,
}

/// A pinned hash map.
pub struct Map<K, V> {
    fd: OwnedFd,
    id: u32,
    pub max_entries: usize,
    types: PhantomData<fn(K) -> V>,
}

impl<K: Pod, V: Pod> Map<K, V> {
    /// Opens the map at `path` and checks its key and value sizes.
    pub fn open(path: &Path) -> io::Result<Self> {
        let (fd, info) = open(path, size_of::<K>(), size_of::<V>())?;
        Ok(Self {
            fd,
            id: info.id,
            max_entries: info.max_entries as usize,
            types: PhantomData,
        })
    }

    fn element(
        &self,
        cmd: libc::c_int,
        key: Option<&K>,
        value: u64,
        flags: u64,
    ) -> io::Result<bool> {
        let mut attr = Element {
            fd: self.fd.as_raw_fd() as u32,
            pad: 0,
            key: key.map_or(0, |k| k as *const K as u64),
            value,
            flags,
        };
        // SAFETY: `attr` has the layout of the element commands. `key` and `value` point
        // to memory of the sizes that `open` compared with the map.
        match unsafe { bpf(cmd, &mut attr) } {
            Ok(_) => Ok(true),
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Returns the value of `key`.
    pub fn get(&self, key: &K) -> io::Result<Option<V>> {
        let mut value = MaybeUninit::<V>::uninit();
        let found = self.element(
            BPF_MAP_LOOKUP_ELEM,
            Some(key),
            value.as_mut_ptr() as u64,
            BPF_ANY,
        )?;
        // SAFETY: on success, the kernel wrote the full value, and `V: Pod` permits all bytes.
        Ok(found.then(|| unsafe { value.assume_init() }))
    }

    /// Returns the value of `key` in a map in which eBPF deletes entries, or in which a different
    /// process replaces them. The kernel gives a deleted entry to a different key immediately, so one
    /// copy can have parts of two values. A lookup during a replacement can find nothing.
    pub fn read(&self, key: &K) -> io::Result<Option<V>>
    where
        V: PartialEq,
    {
        until_equal(|| self.get(key))
    }

    /// Adds or replaces the value of `key`.
    pub fn set(&self, key: &K, value: &V) -> io::Result<()> {
        self.element(
            BPF_MAP_UPDATE_ELEM,
            Some(key),
            value as *const V as u64,
            BPF_ANY,
        )
        .map(drop)
    }

    /// Replaces the value of `key`. Returns false if the key is missing.
    fn replace(&self, key: &K, value: &V) -> io::Result<bool> {
        let value = value as *const V as u64;
        self.element(BPF_MAP_UPDATE_ELEM, Some(key), value, BPF_EXIST)
    }

    /// Deletes `key`. A missing key is not an error.
    pub fn delete(&self, key: &K) -> io::Result<()> {
        self.element(BPF_MAP_DELETE_ELEM, Some(key), 0, BPF_ANY)
            .map(drop)
    }

    /// Returns all keys.
    pub fn keys(&self) -> io::Result<Vec<K>> {
        let mut keys: Vec<K> = Vec::new();
        loop {
            let mut next = MaybeUninit::<K>::uninit();
            if !self.element(
                BPF_MAP_GET_NEXT_KEY,
                keys.last(),
                next.as_mut_ptr() as u64,
                BPF_ANY,
            )? {
                return Ok(keys);
            }
            // SAFETY: on success, the kernel wrote the full key, and `K: Pod` permits all bytes.
            keys.push(unsafe { next.assume_init() });
        }
    }
}

/// Reads until two successive values are equal.
fn until_equal<T: PartialEq>(mut read: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    let mut last = read()?;
    for _ in 1..READ_ATTEMPTS {
        let next = read()?;
        if next == last {
            return Ok(next);
        }
        last = next;
    }
    Err(io::Error::new(
        io::ErrorKind::ResourceBusy,
        "a map entry changes too frequently",
    ))
}

/// A shared mapping of a `BPF_F_MMAPABLE` array of 8-byte words.
struct Words {
    base: NonNull<AtomicU64>,
    count: usize,
    id: u32,
}

// SAFETY: all access goes through atomics, and the mapping lives until `drop`.
unsafe impl Send for Words {}
// SAFETY: as above.
unsafe impl Sync for Words {}

impl Words {
    fn open(path: &Path, value_size: usize) -> io::Result<Self> {
        let (fd, info) = open(path, size_of::<u32>(), value_size)?;
        let count = info.max_entries as usize * value_size / size_of::<u64>();
        // SAFETY: the kernel selects the address, and the length is not more than the map size
        // after the kernel rounds both up to a page.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                count * size_of::<u64>(),
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                0,
            )
        };
        if base == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let base = NonNull::new(base.cast()).ok_or(io::ErrorKind::InvalidData)?;
        Ok(Self {
            base,
            count,
            id: info.id,
        })
    }

    fn get(&self, index: usize) -> Option<&AtomicU64> {
        // SAFETY: the index is in the mapping, which is aligned to a page.
        (index < self.count).then(|| unsafe { self.base.add(index).as_ref() })
    }

    /// Returns two words of the value of a slot, whose layout is `T`.
    fn pair<T>(&self, slot: u32, offset: usize) -> io::Result<(&AtomicU64, &AtomicU64)> {
        let index = (slot as usize * size_of::<T>() + offset) / size_of::<u64>();
        match (self.get(index), self.get(index + 1)) {
            (Some(first), Some(second)) => Ok((first, second)),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("label slot {slot} does not exist"),
            )),
        }
    }
}

impl Drop for Words {
    fn drop(&mut self) {
        // SAFETY: `open` made this mapping with this length.
        unsafe { libc::munmap(self.base.as_ptr().cast(), self.count * size_of::<u64>()) };
    }
}

fn tier_word(l: Label) -> u64 {
    let (f, n) = (l.flags.to_ne_bytes(), l.lineage.to_ne_bytes());
    u64::from_ne_bytes([l.secrecy, l.integrity, f[0], f[1], n[0], n[1], n[2], n[3]])
}

fn label(tier: u64, compartments: u64) -> Label {
    let b = tier.to_ne_bytes();
    Label {
        secrecy: b[0],
        integrity: b[1],
        flags: u16::from_ne_bytes([b[2], b[3]]),
        lineage: u32::from_ne_bytes([b[4], b[5], b[6], b[7]]),
        compartments,
    }
}

/// The memory-mapped `labels` array.
pub struct Labels(Words);

impl Labels {
    /// Fails with [`io::ErrorKind::StaleNetworkFileHandle`] after the loader replaced the maps. The
    /// loader sets the mark in slot 0 before its last copy, so an operation before a successful
    /// check is in the new maps too.
    pub fn check(&self) -> io::Result<()> {
        fence(Ordering::SeqCst);
        match self.0.get(0).map(|mark| mark.load(Ordering::Acquire)) {
            Some(0) => Ok(()),
            _ => Err(io::Error::new(
                io::ErrorKind::StaleNetworkFileHandle,
                "the maps were replaced",
            )),
        }
    }

    fn words(&self, slot: u32, offset: usize) -> io::Result<(&AtomicU64, &AtomicU64)> {
        self.0.pair::<RawPodLabel>(slot, offset)
    }

    /// Reads the label of a slot.
    pub fn get(&self, slot: u32) -> io::Result<PodLabel> {
        let read = |offset| -> io::Result<Label> {
            let (tier, compartments) = self.words(slot, offset)?;
            let compartments = compartments.load(Ordering::Acquire);
            Ok(label(tier.load(Ordering::Acquire), compartments))
        };
        let label = PodLabel {
            all: read(offset_of!(RawPodLabel, all))?,
            direct: read(offset_of!(RawPodLabel, direct))?,
        };
        self.check()?;
        Ok(label)
    }

    /// Joins `l` into a slot. `direct` is true for input that no lease has. Returns the new label of
    /// the pod, and whether it changed.
    pub fn join(&self, slot: u32, l: Label, direct: bool) -> io::Result<(Label, bool)> {
        if direct {
            self.join_words(self.words(slot, offset_of!(RawPodLabel, direct))?, l);
        }
        let joined = self.join_words(self.words(slot, offset_of!(RawPodLabel, all))?, l);
        self.check()?;
        Ok(joined)
    }

    fn join_words(
        &self,
        (tier, compartments): (&AtomicU64, &AtomicU64),
        l: Label,
    ) -> (Label, bool) {
        let old = compartments.fetch_or(l.compartments, Ordering::AcqRel);
        let joined = |word| tier_word(label(word, 0).join(l));
        let before = tier
            .try_update(Ordering::AcqRel, Ordering::Acquire, |word| {
                (joined(word) != word).then(|| joined(word))
            })
            .unwrap_or_else(|word| word);
        let new = label(joined(before), old | l.compartments);
        (new, new != label(before, old))
    }
}

/// All maps that the proxy uses.
pub struct Maps {
    pub labels: Labels,
    /// The memory-mapped `limits` array.
    limits: Words,
    /// The flows of UDP queries and of connections that are open. Only eBPF writes it.
    pub flows: Map<FlowKey, Flow>,
    /// The flow of a socket of this proxy, by file descriptor.
    proxied: Map<i32, Flow>,
    pub flow_labels: Map<FlowLabelKey, FlowLabel>,
    /// More than one query can come from one socket.
    joining: Mutex<()>,
    pub rules: Map<RuleKey, RawRule>,
    pub fqdn_rules: Map<RuleKey, FqdnValue>,
    pub listeners: Map<Addr, u32>,
    guest_listeners: Map<GuestListener, u32>,
    /// The pods by their cgroup. Only the agent writes it.
    pub pods: Map<u64, RawPod>,
    heartbeat: Words,
}

impl Maps {
    /// Opens the maps that the agent pinned below `pin_path`.
    pub fn open(pin_path: &Path) -> io::Result<Self> {
        // The loader renames `labels` last. If it is new, all others are new.
        Ok(Self {
            labels: Labels(Words::open(
                &pin_path.join("labels"),
                size_of::<RawPodLabel>(),
            )?),
            limits: Words::open(&pin_path.join("limits"), size_of::<[RawLimit; 2]>())?,
            flows: Map::open(&pin_path.join("flows"))?,
            proxied: Map::open(&pin_path.join("proxied"))?,
            flow_labels: Map::open(&pin_path.join("flow_labels"))?,
            joining: Mutex::default(),
            rules: Map::open(&pin_path.join("rules"))?,
            fqdn_rules: Map::open(&pin_path.join("fqdn_rules"))?,
            listeners: Map::open(&pin_path.join("listeners"))?,
            guest_listeners: Map::open(&pin_path.join("guest_listeners"))?,
            pods: Map::open(&pin_path.join("pods"))?,
            heartbeat: Words::open(&pin_path.join("heartbeat"), size_of::<u64>())?,
        })
    }

    /// The kernel identifiers of the maps. They change when the agent makes a new map.
    pub fn ids(&self) -> [u32; 11] {
        [
            self.labels.0.id,
            self.limits.id,
            self.flows.id,
            self.proxied.id,
            self.flow_labels.id,
            self.rules.id,
            self.fqdn_rules.id,
            self.listeners.id,
            self.guest_listeners.id,
            self.pods.id,
            self.heartbeat.id,
        ]
    }

    /// Reads the enforced and the audited limit of a slot. The kernel writes a limit before it reads
    /// the label, so a join before this call and its fence cannot miss a new limit.
    pub fn limits(&self, slot: u32) -> io::Result<[Limit; 2]> {
        self.labels.check()?;
        let read = |offset| -> io::Result<Limit> {
            let (first, denied) = self.limits.pair::<[RawLimit; 2]>(slot, offset)?;
            let b = first.load(Ordering::Acquire).to_ne_bytes();
            Ok(Limit {
                secrecy: b[offset_of!(RawLimit, secrecy)],
                integrity: b[offset_of!(RawLimit, integrity)],
                denied: denied.load(Ordering::Acquire),
                rule: u32::from_ne_bytes([b[4], b[5], b[6], b[7]]),
            })
        };
        Ok([read(0)?, read(size_of::<RawLimit>())?])
    }

    /// Tells the kernel that this proxy is active.
    pub fn beat(&self) {
        if let Some(word) = self.heartbeat.get(0) {
            word.store(boottime_ns(), Ordering::Release);
        }
    }

    /// Returns the indexes in `rules` for traffic with `addr`, for the exact port and for all ports.
    pub fn lookup(&self, policy: u32, addr: SocketAddr, protocol: u8) -> io::Result<[u32; 2]> {
        let mut found = [0; 2];
        for (index, (port, protocol)) in found.iter_mut().zip([(addr.port(), protocol), (0, 0)]) {
            let key = RuleKey::new(policy, port, protocol, addr.ip());
            *index = self.rules.get(&key)?.map_or(0, |r| r.index);
        }
        Ok(found)
    }

    /// Marks a socket of this proxy. A listener has an empty flow before `bind`, and a connection to
    /// an application has its flow before `connect`.
    pub fn mark(&self, socket: &impl AsRawFd, flow: &Flow) -> io::Result<()> {
        self.proxied.set(&socket.as_raw_fd(), flow)
    }

    /// Returns the flow of a connection that a listener with a mark accepted.
    pub fn accepted(&self, socket: &impl AsRawFd) -> io::Result<Option<Flow>> {
        let flow = self.proxied.get(&socket.as_raw_fd())?;
        Ok(flow.filter(|flow| flow.cookie != 0))
    }

    /// Returns the label of the data that a process sent.
    pub fn label_from(&self, cookie: u64) -> io::Result<Option<Label>> {
        let label = self
            .flow_labels
            .read(&FlowLabelKey::new(cookie, FROM_PROCESS))?;
        self.labels.check()?;
        Ok(label.map(|l| l.label.into()))
    }

    /// Sets the label of the data to a process, before the first data.
    pub fn set_label_to(&self, cookie: u64, cgroup_id: u64, label: Label) -> io::Result<()> {
        let key = FlowLabelKey::new(cookie, TO_PROCESS);
        let label = label.into();
        self.flow_labels
            .set(&key, &FlowLabel { label, cgroup_id })?;
        self.labels.check()
    }

    /// Joins a label into that of the data to a process. Returns false if the socket is closed.
    pub fn join_label_to(&self, cookie: u64, label: Label) -> io::Result<bool> {
        let key = FlowLabelKey::new(cookie, TO_PROCESS);
        let _one = lock(&self.joining);
        let Some(mut value) = self.flow_labels.read(&key)? else {
            self.labels.check()?;
            return Ok(false);
        };
        value.label = Label::from(value.label).join(label).into();
        let found = self.flow_labels.replace(&key, &value)?;
        self.labels.check()?;
        Ok(found)
    }

    /// Deletes the label of the data that a process sent.
    pub fn delete_label_from(&self, cookie: u64) -> io::Result<()> {
        self.flow_labels
            .delete(&FlowLabelKey::new(cookie, FROM_PROCESS))
    }

    /// Deletes the label of the data to a process. eBPF does this at the end of a connection, so this
    /// is only for a socket that did not connect.
    pub fn delete_label_to(&self, cookie: u64) -> io::Result<()> {
        self.flow_labels
            .delete(&FlowLabelKey::new(cookie, TO_PROCESS))
    }

    /// Joins `carry` of the label into each label of data to a process.
    pub fn carry_labels_to(&self, carry: impl Fn(Label) -> Label) -> io::Result<()> {
        let keys = self.flow_labels.keys()?;
        for key in keys.iter().filter(|key| key.direction == TO_PROCESS) {
            if let Some(value) = self.flow_labels.get(key)? {
                self.join_label_to(key.cookie, carry(value.label.into()))?;
            }
        }
        Ok(())
    }

    /// Deletes the labels of the connections of an earlier process. eBPF deletes those of UDP sockets.
    /// It writes a flow before the labels, so this reads the labels first.
    pub fn delete_old_labels(&self) -> io::Result<()> {
        let keys = self.flow_labels.keys()?;
        let mut udp = HashSet::new();
        for key in self.flows.keys()?.iter().filter(|k| k.protocol == UDP) {
            udp.extend(self.flows.read(key)?.map(|flow| flow.cookie));
        }
        keys.iter()
            .filter(|key| !udp.contains(&key.cookie))
            .try_for_each(|key| self.flow_labels.delete(key))
    }

    /// Steers inbound connections for `ip` to `listener`.
    pub fn listen(&self, ip: IpAddr, listener: BorrowedFd<'_>) -> io::Result<()> {
        self.listeners
            .set(&ip.into(), &(listener.as_raw_fd() as u32))
    }

    /// Gives the packets that the sandbox with the address `ip` sends to `listener`, which has the
    /// address `local`.
    pub fn listen_to_guest(
        &self,
        ip: IpAddr,
        local: SocketAddr,
        protocol: u8,
        listener: BorrowedFd<'_>,
    ) -> io::Result<()> {
        let key = GuestListener {
            guest: ip.into(),
            port: local.port(),
            protocol,
            pad: 0,
        };
        self.guest_listeners
            .set(&key, &(listener.as_raw_fd() as u32))
    }
}

/// Nanoseconds of `CLOCK_BOOTTIME`, the clock of all times in the maps.
pub fn boottime_ns() -> u64 {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `t` is valid for writes. CLOCK_BOOTTIME exists in each supported kernel.
    unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut t) };
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::process::{Command, Stdio};

    use super::*;
    use crate::netns::GUEST_CLIENT;
    use crate::pod::{DNS_PORT, OUTBOUND_PORT};

    #[test]
    fn read_needs_two_equal_values() {
        let read = |values: &[u8]| {
            let mut values = values.iter().copied();
            until_equal(|| Ok(values.next().unwrap())).ok()
        };
        assert_eq!(read(&[1, 1]), Some(1));
        assert_eq!(read(&[1, 2, 1, 3, 3]), Some(3));
        assert_eq!(read(&[1, 2, 1, 2, 1, 2, 1, 2]), None);
    }

    #[test]
    fn layouts_match_abi_h() {
        let mut c =
            String::from("#include <linux/bpf.h>\n#include <stddef.h>\n#include \"abi.h\"\n");
        macro_rules! check {
            ($rust:ty, $c:literal, $($field:ident => $member:literal),*) => {
                writeln!(c, "_Static_assert(sizeof(struct {}) == {}, \"size of {}\");", $c, size_of::<$rust>(), $c).unwrap();
                $(writeln!(c, "_Static_assert(offsetof(struct {}, {}) == {}, \"{}.{}\");",
                    $c, $member, offset_of!($rust, $field), $c, $member).unwrap();)*
            };
        }
        check!(Addr, "addr",);
        check!(RawLabel, "label", secrecy => "secrecy", integrity => "integrity", flags => "flags",
            lineage => "lineage", compartments => "compartments");
        check!(RawLimit, "limit", secrecy => "secrecy", integrity => "integrity", rule => "rule", denied => "denied");
        check!(RawPodLabel, "pod_label", all => "all", direct => "direct");
        check!(RawGuard, "guard", max_secrecy => "max_secrecy", min_integrity => "min_integrity", closed => "closed",
            allowed => "allowed");
        check!(RawRule, "rule", source => "source", guards => "guards", flags => "flags", index => "index");
        check!(RuleKey, "rule_key", prefixlen => "prefixlen", policy => "policy", port => "port",
            protocol => "protocol", addr => "addr");
        check!(FqdnValue, "fqdn_rule", rule => "rule", expires_ns => "expires_ns");
        check!(FlowKey, "flow_key", netns => "netns", saddr => "saddr", sport => "sport", dport => "dport",
            protocol => "protocol");
        check!(Flow, "flow", daddr => "daddr", dport => "dport", accepted => "accepted", policy => "policy", cgroup_id => "cgroup_id",
            cookie => "cookie", rules => "rules");
        check!(RawPod, "pod", slot => "slot", policy => "policy", flags => "flags", node_netns => "node_netns");
        check!(FlowLabelKey, "flow_label_key", cookie => "cookie", direction => "direction");
        check!(FlowLabel, "flow_label", label => "label", cgroup_id => "cgroup_id");
        check!(GuestListener, "guest_listener", guest => "guest", port => "port", protocol => "protocol");
        check!(TcpEnds, "tcp_ends", saddr => "saddr", daddr => "daddr", sport => "sport", dport => "dport");
        let guest6 = u128::from(GUEST_CLIENT.1);
        for (name, value) in [
            ("LIMIT_ENFORCE", 0),
            ("LIMIT_AUDIT", 1),
            ("RULE_MATCHES", RULE_MATCHES as u32),
            ("RULE_KEY_BITS", RULE_KEY_BITS),
            ("RULE_REDIRECT", RULE_REDIRECT),
            ("RULE_FAIL_OPEN", RULE_FAIL_OPEN),
            ("FLOW_FROM_PROCESS", FROM_PROCESS),
            ("FLOW_TO_PROCESS", TO_PROCESS),
            ("WIRE_PORT", OUTBOUND_PORT.into()),
            ("WIRE_DNS_PORT", DNS_PORT.into()),
            ("GUEST_CLIENT4", GUEST_CLIENT.0.into()),
            ("GUEST_CLIENT6_FIRST", (guest6 >> 96) as u32),
            ("GUEST_CLIENT6_LAST", guest6 as u32),
        ] {
            writeln!(c, "_Static_assert({name} == {value}, \"{name}\");").unwrap();
        }

        let mut cc = Command::new("cc")
            .args([
                "-fsyntax-only",
                "-x",
                "c",
                "-I",
                concat!(env!("CARGO_MANIFEST_DIR"), "/../../bpf"),
                "-",
            ])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        io::Write::write_all(&mut cc.stdin.take().unwrap(), c.as_bytes()).unwrap();
        assert!(cc.wait().unwrap().success(), "bpf/abi.h and maps.rs differ");
    }
}
