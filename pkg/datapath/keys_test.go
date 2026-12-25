//go:build linux

package datapath

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

const (
	sessionKeyring = -3
	userKeyring    = -4
	everyUserKey   = 0x3f3f3f3f // each process can do each operation
)

func (p *process) keyctl(command, key, value int) error {
	return p.do(Call{Op: "keyctl", Type: command, FD: key, Value: value}).err()
}

func (p *process) addKey(name string, keyring int) (int, error) {
	r := p.do(Call{Op: "add key", Path: name, Data: []byte("secret"), Value: keyring})
	return r.N, r.err()
}

// keyring gives the process a new session keyring, as a container runtime does.
func (p *process) keyring(t *testing.T, name string) int {
	t.Helper()
	id := p.must(t, Call{Op: "keyctl", Type: unix.KEYCTL_JOIN_SESSION_KEYRING, Path: name}).N
	p.must(t, Call{Op: "keyctl", Type: unix.KEYCTL_SETPERM, FD: id, Value: everyUserKey})
	return id
}

// key adds a key to the session keyring. Only the hooks prevent its use by a different process.
func (p *process) key(t *testing.T, name string) int {
	t.Helper()
	id, err := p.addKey(name, sessionKeyring)
	if err != nil {
		t.Fatalf("%s: adding a key: %v", p.name, err)
	}
	p.must(t, Call{Op: "keyctl", Type: unix.KEYCTL_SETPERM, FD: id, Value: everyUserKey})
	return id
}

func (p *process) mustReadKey(t *testing.T, key int) {
	t.Helper()
	if r := p.do(Call{Op: "keyctl", Type: unix.KEYCTL_READ, FD: key}); r.err() != nil || string(r.Data) != "secret" {
		t.Errorf("%s: reading the key = %q, %v, want its data", p.name, r.Data, r.err())
	}
}

func (p *process) mustNotReadKey(t *testing.T, key int) {
	t.Helper()
	// The kernel replaces the error of the hook with ENOKEY here.
	if r := p.do(Call{Op: "keyctl", Type: unix.KEYCTL_READ, FD: key}); !errors.Is(r.err(), unix.ENOKEY) {
		t.Errorf("%s: reading the key = %q, %v, want ENOKEY", p.name, r.Data, r.err())
	}
}

// open starts a pod without a policy.
func (n *node) open(t *testing.T, name string) *pod {
	t.Helper()
	p := n.pod(t, name, "burstable")
	n.register(t, p, Pod{Slot: uint32(n.next)})
	return p
}

func TestKeysOfPods(t *testing.T) {
	n := unixNode(t)
	governed, open := n.governed(t, "governed", 0), n.open(t, "open")
	for _, tt := range []struct {
		name     string
		from, to *pod
	}{
		{"governed to governed", governed, n.governed(t, "other governed", 0)},
		{"governed to open", governed, open},
		{"open to governed", open, governed},
	} {
		t.Run(tt.name, func(t *testing.T) {
			name := "_ses." + strings.ReplaceAll(tt.name, " ", "-")
			ring := tt.from.keyring(t, name)
			key := tt.from.key(t, "key")
			own := tt.to.keyring(t, "")
			for _, c := range []struct {
				name               string
				command, id, value int
			}{
				{"describe", unix.KEYCTL_DESCRIBE, key, 0},
				{"link", unix.KEYCTL_LINK, key, own},
				{"link into", unix.KEYCTL_LINK, own, ring},
				{"unlink", unix.KEYCTL_UNLINK, key, ring},
				{"clear", unix.KEYCTL_CLEAR, ring, 0},
				{"set the permissions", unix.KEYCTL_SETPERM, key, 0},
				{"set the time limit", unix.KEYCTL_SET_TIMEOUT, key, 1000},
				{"revoke", unix.KEYCTL_REVOKE, key, 0},
				{"invalidate", unix.KEYCTL_INVALIDATE, key, 0},
			} {
				if err := tt.to.keyctl(c.command, c.id, c.value); !errors.Is(err, unix.EACCES) {
					t.Errorf("%s = %v, want EACCES", c.name, err)
				}
			}
			tt.to.mustNotReadKey(t, key)
			tt.to.mustNotReadKey(t, ring)
			if r := tt.to.do(Call{Op: "keyctl", Type: unix.KEYCTL_SEARCH, FD: ring, Path: "key"}); !errors.Is(r.err(), unix.EACCES) {
				t.Errorf("search = %d, %v, want EACCES", r.N, r.err())
			}
			if _, err := tt.to.addKey("answer", ring); !errors.Is(err, unix.EACCES) {
				t.Errorf("adding a key to the keyring of a different pod = %v, want EACCES", err)
			}
			if list := string(tt.to.must(t, Call{Op: "open", Path: "/proc/keys"}).Data); strings.Contains(list, name) {
				t.Errorf("/proc/keys has the keyring %s", name)
			}
			if got := tt.to.keyring(t, name); got == ring {
				t.Error("the name of the keyring gives access to it")
			}
			n.event(t, func(e Event) bool { return e.Kind == EventKey && e.Blocked && e.CgroupID == tt.to.id && e.PID != 0 })
			tt.from.mustReadKey(t, key)
			tt.from.spawn(t).mustReadKey(t, key)
		})
	}
}

func TestUserKeyring(t *testing.T) {
	n := unixNode(t)
	governed, open, other := n.governed(t, "governed", 0), n.open(t, "open"), n.open(t, "other")
	if _, err := governed.addKey("datapath-test", userKeyring); !errors.Is(err, unix.ENOKEY) {
		t.Errorf("a governed pod adds a key to the user keyring: %v, want ENOKEY", err)
	}
	for _, p := range []*pod{open, other} {
		p.keyring(t, "")
		if err := p.keyctl(unix.KEYCTL_LINK, userKeyring, sessionKeyring); err != nil {
			t.Fatal(err)
		}
	}
	key, err := open.addKey("datapath-test", userKeyring)
	if err != nil {
		t.Fatalf("a pod without a policy adds a key to the user keyring: %v", err)
	}
	t.Cleanup(func() { _ = open.keyctl(unix.KEYCTL_UNLINK, key, userKeyring) })
	other.mustReadKey(t, key)
	if r := governed.do(Call{Op: "keyctl", Type: unix.KEYCTL_SEARCH, FD: userKeyring, Path: "datapath-test"}); !errors.Is(r.err(), unix.ENOKEY) {
		t.Errorf("a governed pod searches the user keyring: %d, %v, want ENOKEY", r.N, r.err())
	}
	governed.mustNotReadKey(t, key)
}

// inUserns starts a governed pod with its own user namespace.
func (n *node) inUserns(t *testing.T) *process {
	t.Helper()
	p := &pod{cgroup: mkdir(t, n.cfg.CgroupRoot, "kubepods", "pod-userns")}
	p.id = inode(t, p.cgroup)
	n.register(t, p, Pod{Slot: uint32(n.next + 1), Policy: policyID})
	return n.start(t, processConfig{name: "userns", cgroup: mkdir(t, p.cgroup, "container"), userns: true})
}

func TestUserKeyringOfNamespace(t *testing.T) {
	p := unixNode(t).inUserns(t)
	p.keyring(t, "")
	if err := p.keyctl(unix.KEYCTL_LINK, userKeyring, sessionKeyring); err != nil {
		t.Fatal(err)
	}
	key, err := p.addKey("datapath-test", userKeyring)
	if err != nil {
		t.Fatalf("adding a key to the user keyring: %v", err)
	}
	p.mustReadKey(t, key)
}

// A container can start before the agent registers its pod.
func TestKeysBeforePolicy(t *testing.T) {
	n := unixNode(t)
	p, other := n.pod(t, "early", ""), n.open(t, "other")
	p.keyring(t, "")
	own, shared := p.key(t, "own"), p.key(t, "shared")
	other.mustReadKey(t, shared)
	n.register(t, p, Pod{Slot: 1, Policy: policyID})
	p.mustReadKey(t, own)
	other.mustNotReadKey(t, own)
	p.mustNotReadKey(t, shared)
	p.key(t, "new")
}

// A process of the node can make the session keyring of a container.
func TestKeysOfNode(t *testing.T) {
	n := unixNode(t)
	node, governed, open := n.external(t, "node"), n.governed(t, "governed", 0), n.open(t, "open")
	node.keyring(t, "")
	key := node.key(t, "node")
	governed.mustNotReadKey(t, key)
	open.mustReadKey(t, key)
	governed.keyring(t, "")
	node.mustReadKey(t, governed.key(t, "governed"))
}

func TestFullKeys(t *testing.T) {
	n := unixNode(t)
	governed, open := n.governed(t, "governed", 0), n.open(t, "open")
	governed.keyring(t, "")
	open.keyring(t, "")
	fill(t, n.core.Maps[coreMapKeys], func(i uint32) uint64 { return uint64(i) })
	if _, err := governed.addKey("key", sessionKeyring); !errors.Is(err, unix.ENOMEM) {
		t.Errorf("adding a key without space for its entry = %v, want ENOMEM", err)
	}
	n.event(t, func(e Event) bool { return e.Kind == EventMapFull && e.Blocked && e.CgroupID == governed.id })
	governed.mustNotReadKey(t, open.key(t, "key"))
}

func TestKeyEntriesEnd(t *testing.T) {
	n := unixNode(t)
	p := n.governed(t, "governed", 0)
	entries := func() int {
		found, err := matches(n.core.Maps[coreMapKeys], func(_ *uint64, o *coreKeyOwner) bool { return slices.Contains(o.Cgroups[:], p.id) })
		if err != nil {
			t.Fatal(err)
		}
		return len(found)
	}
	p.keyring(t, "")
	key := p.key(t, "key")
	if got := entries(); got < 2 {
		t.Fatalf("the pod has %d entries, want one for each key", got)
	}
	before := entries()
	if err := p.keyctl(unix.KEYCTL_UNLINK, key, sessionKeyring); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the end of the entry", func() bool { return entries() < before })
}

// Without the refusal, the kernel starts /sbin/request-key on the node with this text.
func TestKeyRequest(t *testing.T) {
	n := unixNode(t)
	for _, p := range []*process{n.governed(t, "governed", 0).process, n.inUserns(t)} {
		p.keyring(t, "")
		if err := p.do(Call{Op: "request key", Path: "datapath-test", Data: []byte("text")}).err(); !errors.Is(err, unix.EACCES) {
			t.Errorf("%s: requesting a key from a program of the node = %v, want EACCES", p.name, err)
		}
	}
}
