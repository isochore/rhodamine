//go:build linux

package datapath

import (
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/pkg/lattice"
)

// noSecret does not permit the label secret.
var noSecret = Bounds{
	Enforce: lattice.Guard{MaxSecrecy: secret.Secrecy - 1, AllowedCompartments: ^uint64(0)},
	Audit:   lattice.Unguarded,
	Rule:    9,
}

const (
	accessACL    = "system.posix_acl_access"
	newAttribute = "trusted.new"
)

// change is an operation that puts data into a volume. The directory has the file "file".
type change struct {
	name string
	run  func(dir, file string) error
}

var changes = []change{
	{"open for write", func(_, file string) error { return openAndClose(file, unix.O_WRONLY) }},
	{"open for read and write", func(_, file string) error { return openAndClose(file, unix.O_RDWR) }},
	{"temporary file", func(dir, _ string) error { return openAndClose(dir, unix.O_WRONLY|unix.O_TMPFILE) }},
	{"create", func(dir, _ string) error { return openAndClose(filepath.Join(dir, "new"), unix.O_RDONLY|unix.O_CREAT) }},
	{"link", func(dir, file string) error { return unix.Link(file, filepath.Join(dir, "new")) }},
	{"unlink", func(_, file string) error { return unix.Unlink(file) }},
	{"symlink", func(dir, _ string) error { return unix.Symlink("data", filepath.Join(dir, "new")) }},
	{"mkdir", func(dir, _ string) error { return unix.Mkdir(filepath.Join(dir, "new"), 0o700) }},
	{"rmdir", func(dir, _ string) error { return unix.Rmdir(filepath.Join(dir, "directory")) }},
	{"mknod", func(dir, _ string) error { return unix.Mkfifo(filepath.Join(dir, "new"), 0o600) }},
	{"rename", func(dir, file string) error { return unix.Rename(file, filepath.Join(dir, "new")) }},
	{"truncate", func(_, file string) error { return unix.Truncate(file, 3) }},
	{"mode", func(_, file string) error { return unix.Chmod(file, 0o644) }},
	{"owner", func(_, file string) error { return unix.Chown(file, 1, 1) }},
	{"times", func(_, file string) error { return unix.Utimes(file, make([]unix.Timeval, 2)) }},
	{"set an extended attribute", func(_, file string) error { return unix.Setxattr(file, newAttribute, []byte("data"), 0) }},
	{"remove an extended attribute", func(_, file string) error { return unix.Removexattr(file, "trusted.old") }},
	{"set an ACL", func(_, file string) error { return unix.Setxattr(file, accessACL, acl(1000), 0) }},
	{"remove an ACL", func(_, file string) error { return unix.Removexattr(file, accessACL) }},
	{"file flags", func(_, file string) error {
		fd, err := unix.Open(file, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer func() { _ = unix.Close(fd) }()
		return unix.IoctlSetPointerInt(fd, unix.FS_IOC_SETFLAGS, 0x40)
	}},
	{"file flags without an open file", func(_, file string) error {
		const fileSetattr, noDump = 469, 0x80
		path, err := unix.BytePtrFromString(file)
		if err != nil {
			return err
		}
		attributes := [3]uint64{noDump}
		here := unix.AT_FDCWD
		if _, _, errno := unix.Syscall6(fileSetattr, uintptr(here), uintptr(unsafe.Pointer(path)),
			uintptr(unsafe.Pointer(&attributes)), unsafe.Sizeof(attributes), 0, 0); errno != 0 {
			return errno
		}
		return nil
	}},
}

func openAndClose(path string, flags int) error {
	fd, err := unix.Open(path, flags|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	return unix.Close(fd)
}

// acl permits one more user to read a file.
func acl(uid uint32) []byte {
	const user, namedUser, group, mask, other, nobody = 1, 2, 4, 0x10, 0x20, ^uint32(0)
	b := binary.LittleEndian.AppendUint32(nil, 2)
	for _, entry := range [][3]uint32{{user, 6, nobody}, {namedUser, 4, uid}, {group, 4, nobody}, {mask, 4, nobody}, {other, 0, nobody}} {
		b = binary.LittleEndian.AppendUint16(b, uint16(entry[0]))
		b = binary.LittleEndian.AppendUint16(b, uint16(entry[1]))
		b = binary.LittleEndian.AppendUint32(b, entry[2])
	}
	return b
}

// changeVolume runs the change Value in the directory Path.
func changeVolume(c Call) error {
	return changes[c.Value].run(c.Path, filepath.Join(c.Path, "file"))
}

// readFile uses the operations of a process that only reads the file.
func readFile(path string) error {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	page, err := unix.Mmap(fd, 0, 1, unix.PROT_READ, unix.MAP_SHARED)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Munmap(page) }()
	_, errRead := unix.Pread(fd, make([]byte, 1), 0)
	_, errList := unix.Listxattr(path, nil)
	if _, err := unix.Getxattr(path, newAttribute, nil); !errors.Is(err, unix.ENODATA) && !errors.Is(err, unix.EOPNOTSUPP) {
		return fmt.Errorf("getxattr() of a missing attribute = %w", err)
	}
	return errors.Join(errRead, errList,
		unix.Access(path, unix.R_OK), unix.Fstat(fd, new(unix.Stat_t)), unix.Fstatfs(fd, new(unix.Statfs_t)),
		unix.Flock(fd, unix.LOCK_EX), unix.FcntlFlock(uintptr(fd), unix.F_SETLK, &unix.Flock_t{Type: unix.F_RDLCK}),
		unix.Fadvise(fd, 0, 0, unix.FADV_WILLNEED), unix.Madvise(page, unix.MADV_WILLNEED))
}

// mappings has the mapped pages by the file descriptor.
var mappings = map[int][]byte{}

func mapFile(c Call) (err error) {
	if c.Op == "unmap" {
		return unix.Munmap(mappings[c.FD])
	}
	mappings[c.FD], err = unix.Mmap(c.FD, 0, os.Getpagesize(), unix.PROT_READ|unix.PROT_WRITE, cmp.Or(c.Type, unix.MAP_SHARED))
	return err
}

// copyStalled copies the stalled page of the userfaultfd File into the mapping of FD.
func copyStalled(c Call) error {
	value, _ := stalled.Load(c.File)
	from, ok := value.([]byte)
	if !ok {
		return unix.EBADF
	}
	to := mappings[c.FD]
	_, err := unix.ProcessVMWritev(os.Getpid(), []unix.Iovec{{Base: &from[0], Len: uint64(len(from))}},
		[]unix.RemoteIovec{{Base: uintptr(unsafe.Pointer(&to[0])), Len: len(to)}}, 0)
	return err
}

// ring is an io_uring with one entry.
type ring struct {
	fd    uintptr
	tail  []byte
	entry []byte
}

// buffers has the ring of each registered mapping by the file descriptor.
var buffers = map[int]*ring{}

func newRing() (*ring, error) {
	const (
		tail, array = 11, 16 // the offsets of two values of the ring, in struct io_uring_params
		entries     = 0x10000000
	)
	var params [30]uint32
	fd, _, errno := unix.Syscall(unix.SYS_IO_URING_SETUP, 1, uintptr(unsafe.Pointer(&params)), 0)
	if errno != 0 {
		return nil, errno
	}
	shared, err := unix.Mmap(int(fd), 0, int(params[array])+4, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return nil, err
	}
	entry, err := unix.Mmap(int(fd), entries, 64, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	return &ring{fd, shared[params[tail]:], entry}, err
}

// start starts the first operation of the ring, and waits for the end of wait operations.
func (r *ring) start(operation byte, fd int, address uint64, size int, wait uintptr) error {
	const getEvents = 1
	r.entry[0] = operation
	binary.NativeEndian.PutUint32(r.entry[4:], uint32(fd))
	binary.NativeEndian.PutUint64(r.entry[16:], address)
	binary.NativeEndian.PutUint32(r.entry[24:], uint32(size))
	binary.NativeEndian.PutUint32(r.tail, 1)
	if _, _, errno := unix.Syscall6(unix.SYS_IO_URING_ENTER, r.fd, 1, wait, getEvents, 0, 0); errno != 0 {
		return errno
	}
	return nil
}

// useRing starts a write of Value bytes from the pipe File to FD, which continues after this
// function if the pipe is empty. It can also register the mapping of FD, and later read a page of
// File into the mapping.
func useRing(c Call) error {
	const opReadFixed, opSplice, noOffset = 4, 30, ^uint64(0)
	if c.Op == "read into buffer" {
		page := mappings[c.FD]
		return buffers[c.FD].start(opReadFixed, c.File, uint64(uintptr(unsafe.Pointer(&page[0]))), len(page), 1)
	}
	r, err := newRing()
	if err != nil {
		return err
	}
	if c.Op == "write pipe async" {
		binary.NativeEndian.PutUint32(r.entry[44:], uint32(c.File))
		return r.start(opSplice, c.FD, noOffset, c.Value, 0)
	}
	page := mappings[c.FD]
	buffer := unix.Iovec{Base: &page[0], Len: uint64(len(page))}
	if _, _, errno := unix.Syscall6(unix.SYS_IO_URING_REGISTER, r.fd, 0, uintptr(unsafe.Pointer(&buffer)), 1, 0, 0); errno != 0 {
		return errno
	}
	buffers[c.FD] = r
	return nil
}

// volumeLimits are the limits of a pod that has one volume in dir.
func volumeLimits(t *testing.T, dir string, b Bounds) Limits {
	t.Helper()
	return Limits{Volumes: map[uint64]Bounds{device(t, dir): b}}
}

// volumeNode has an external process whose data gets the label secret.
func volumeNode(t *testing.T, options ...nodeOption) (n *node, source *process) {
	t.Helper()
	n = newNode(t, options...)
	source = n.external(t, "source")
	n.policy(t, policyID, guard(netip.PrefixFrom(source.v4, 32).String(), &pb.Rule{Source: secret.Proto()}))
	return n, source
}

// hookNode is a volumeNode for a kernel that has process hooks.
func hookNode(t *testing.T) (n *node, source *process) {
	t.Helper()
	n, source = volumeNode(t)
	if n.caps.Hooks == HooksNone {
		t.Skip(noHooks)
	}
	return n, source
}

func volumeScopes(n *node) []uint32 {
	if n.caps.TaskScope {
		return []uint32{0, LeaseScope, TaskScope}
	}
	return []uint32{0, LeaseScope}
}

func TestVolumeGuard(t *testing.T) {
	n, source := hookNode(t)
	for _, flags := range volumeScopes(n) {
		volume := makeVolume(t)
		p := n.governed(t, fmt.Sprintf("client%d", flags), flags, volumeLimits(t, volume, noSecret))
		var possible []int
		prepare := func(when string, i int) string {
			dir := mkdir(t, volume, when+" "+changes[i].name)
			file := filepath.Join(dir, "file")
			if err := os.WriteFile(file, []byte("data"), 0o600); err != nil {
				t.Fatal(err)
			}
			mkdir(t, dir, "directory")
			// Some kernels have no attributes in tmpfs. The change then fails too.
			_, _ = unix.Setxattr(file, "trusted.old", []byte("data"), 0), unix.Setxattr(file, accessACL, acl(1), 0)
			return dir
		}
		for i := range changes {
			switch err := p.do(Call{Op: "change", Path: prepare("low", i), Value: i}).err(); {
			case errors.Is(err, unix.EOPNOTSUPP), errors.Is(err, unix.ENOSYS), errors.Is(err, unix.ENOTTY):
				t.Logf("flags %d: this kernel does not have %q: %v", flags, changes[i].name, err)
			case err != nil:
				t.Errorf("flags %d: %s with a permitted label = %v", flags, changes[i].name, err)
			default:
				possible = append(possible, i)
			}
		}
		client, remote := open(t, p.process, source, unix.SOCK_STREAM)
		if err := remote.send("secret"); err != nil {
			t.Fatal(err)
		}
		client.mustReceive(t, "secret")
		for _, i := range possible {
			if err := p.do(Call{Op: "change", Path: prepare("high", i), Value: i}).err(); !errors.Is(err, unix.EPERM) {
				t.Errorf("flags %d: %s with a label over the bounds = %v, want EPERM", flags, changes[i].name, err)
			}
		}
		n.event(t, func(e Event) bool {
			return e.Kind == EventViolation && e.Blocked && e.CgroupID == p.id && e.Rule == noSecret.Rule && e.Label == secret
		})
		p.must(t, Call{Op: "open", Path: filepath.Join(volume, "file")})
		if err := p.do(Call{Op: "change", Path: makeVolume(t)}).err(); err != nil {
			t.Errorf("flags %d: open() for write in a different volume = %v", flags, err)
		}
	}
}

// A pod that only reads a volume must not send an event for a write.
func TestVolumeRead(t *testing.T) {
	const (
		ioctlSwapBoot = 0x6611 // EXT4_IOC_SWAP_BOOT, without a direction
		ioctlClose    = 0x5451 // FIOCLEX
	)
	n, _ := hookNode(t)
	dir := makeVolume(t)
	path := filepath.Join(dir, "file")
	reader, writer := n.governed(t, "reader", 0, volumeLimits(t, dir, noSecret)), n.governed(t, "writer", 0, volumeLimits(t, dir, noSecret))
	for _, p := range []*pod{reader, writer} {
		n.Join(p.slot, secret)
		p.must(t, Call{Op: "read file", Path: path})
	}
	for _, tt := range []struct {
		p       *pod
		command int
		want    error
	}{
		{reader, unix.TCGETS, unix.ENOTTY},
		{reader, unix.TCGETS2, unix.ENOTTY},
		{reader, unix.TIOCINQ, nil},
		{reader, ioctlClose, nil},
		{writer, unix.FS_IOC_SETFLAGS, unix.EPERM},
		{writer, ioctlSwapBoot, unix.EPERM},
		{writer, unix.TCSETS2, unix.EPERM}, // FUSE sends the data to its server.
	} {
		file := tt.p.must(t, Call{Op: "open file", Path: path}).N
		if err := tt.p.do(Call{Op: "ioctl", FD: file, Value: tt.command}).err(); !errors.Is(err, tt.want) {
			t.Errorf("ioctl(%#x) in %s = %v, want %v", tt.command, tt.p.name, err, tt.want)
		}
	}
	violates := func(p *pod) func(Event) bool {
		return func(e Event) bool { return e.Kind == EventViolation && e.CgroupID == p.id }
	}
	n.event(t, violates(writer))
	n.mu.Lock()
	defer n.mu.Unlock()
	if slices.ContainsFunc(n.received, violates(reader)) {
		t.Error("a pod that only reads the volume sent an event for a violation")
	}
}

func (p *process) openForWrite(t *testing.T, path string) int {
	t.Helper()
	return p.must(t, Call{Op: "open file", Path: path, Type: unix.O_RDWR}).N
}

func (p *process) mustNotOpenForWrite(t *testing.T, path, when string) {
	t.Helper()
	if err := p.do(Call{Op: "open file", Path: path, Type: unix.O_WRONLY}).err(); !errors.Is(err, unix.EPERM) {
		t.Errorf("%s: open() for write in %s = %v, want EPERM", when, p.name, err)
	}
}

// The limit ends with the last write, and not with the file descriptor.
func TestVolumeLimit(t *testing.T) {
	n, source := hookNode(t)
	all, other := t, n.external(t, "other")
	const data = "public"
	// writePipe starts a write from an empty pipe to a file, and closes the file. The function that
	// it returns puts data into the pipe.
	writePipe := func(t *testing.T, p *pod, dir string, write func(file, pipe int)) func() {
		path := filepath.Join(t.TempDir(), "pipe")
		if err := unix.Mkfifo(path, 0o600); err != nil {
			t.Fatal(err)
		}
		file, pipe := p.openForWrite(t, filepath.Join(dir, "file")), p.openForWrite(t, path)
		write(file, pipe)
		p.must(t, Call{Op: "close", FD: file})
		return func() { p.must(t, Call{Op: "send", FD: pipe, Data: []byte(data)}) }
	}
	// Each function returns a function that ends its write.
	writes := map[string]func(t *testing.T, p *pod, dir string) func(){
		"open file": func(t *testing.T, p *pod, dir string) func() {
			file := p.openForWrite(t, filepath.Join(dir, "file"))
			return func() { p.must(t, Call{Op: "close", FD: file}) }
		},
		"open file before a restart of the agent": func(t *testing.T, p *pod, dir string) func() {
			file := p.openForWrite(t, filepath.Join(dir, "file"))
			n.load(all)
			return func() { p.must(t, Call{Op: "close", FD: file}) }
		},
		"private mapping": func(t *testing.T, p *pod, dir string) func() {
			file := p.openForWrite(t, filepath.Join(dir, "file"))
			p.must(t, Call{Op: "map", FD: file, Type: unix.MAP_PRIVATE})
			p.must(t, Call{Op: "close", FD: file})
			return func() { p.must(t, Call{Op: "unmap", FD: file}) }
		},
		// The kernel copies the argument of the command after the hook.
		"command for a directory": func(t *testing.T, p *pod, dir string) func() {
			file := p.must(t, Call{Op: "open file", Path: dir}).N
			_ = p.do(Call{Op: "ioctl", FD: file, Value: unix.FS_IOC_SETFLAGS}) // some kernels do not have it in tmpfs
			return func() { p.must(t, Call{Op: "close", FD: file}) }
		},
		"write": func(t *testing.T, p *pod, dir string) func() {
			return writePipe(t, p, dir, func(file, pipe int) {
				go p.do(Call{Op: "write pipe", FD: file, File: pipe, Value: len(data)})
				eventually(t, "the start of the write", func() bool { return p.waits(t, unix.SYS_SPLICE) })
			})
		},
		"asynchronous write": func(t *testing.T, p *pod, dir string) func() {
			return writePipe(t, p, dir, func(file, pipe int) {
				err := p.do(Call{Op: "write pipe async", FD: file, File: pipe, Value: len(data)}).err()
				if errors.Is(err, unix.ENOSYS) {
					t.Skip("the kernel has no io_uring")
				} else if err != nil {
					t.Fatal(err)
				}
				// A thread of the kernel gets the file when it starts.
				eventually(t, "the start of the write", func() bool { return p.hasThread(t, "wchan", "pipe_wait") })
			})
		},
	}
	for name, start := range writes {
		for _, flags := range volumeScopes(n) {
			t.Run(fmt.Sprintf("%s, flags %d", name, flags), func(t *testing.T) {
				dir := makeVolume(t)
				p := n.governed(t, strings.ReplaceAll(name, " ", "-")+strconv.Itoa(int(flags)), flags, volumeLimits(t, dir, noSecret))
				path := filepath.Join(dir, "file")
				client, remote := open(t, p.process, source, unix.SOCK_STREAM)
				low, lowRemote := open(t, p.process, other, unix.SOCK_STREAM)
				reader := p.must(t, Call{Op: "open file", Path: path}).N
				end := start(t, p, dir)
				if err := errors.Join(remote.send("secret"), lowRemote.send("public")); err != nil {
					t.Fatal(err)
				}
				low.mustReceive(t, "public")
				client.mustNotReceive(t, "during the write")
				n.event(t, func(e Event) bool {
					return e.Kind == EventViolation && e.Blocked && e.CgroupID == p.id && e.Rule == noSecret.Rule && e.Label == secret
				})
				if got := n.Label(p.slot); got != lattice.Bottom {
					t.Errorf("flags %d: the label after refused data = %+v", flags, got)
				}
				end()
				client.mustReceive(t, "secret")
				p.mustNotOpenForWrite(t, path, "after the secret")
				p.must(t, Call{Op: "close", FD: reader})
			})
		}
	}
	files := n.core.Maps[coreMapFiles]
	eventually(t, "the end of the entries", func() bool { return !files.Iterate().Next(new(uint64), new(uint64)) })
}

// overlay mounts an overlay in a new user namespace, with dir as its upper layer. It returns the
// directory of the overlay.
func overlay(t *testing.T, dir string) string {
	t.Helper()
	const mount = "mkdir $0/lower $0/upper $0/work $0/merged && " +
		"mount -t overlay -o lowerdir=$0/lower,upperdir=$0/upper,workdir=$0/work overlay $0/merged && " +
		"echo public > $0/merged/file && echo && read -r _"
	c := exec.Command("unshare", "--user", "--map-root-user", "--mount", "sh", "-c", mount, dir)
	c.Stderr = os.Stderr
	in, errIn := c.StdinPipe()
	out, errOut := c.StdoutPipe()
	if err := errors.Join(errIn, errOut, c.Start()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = in.Close()
		_ = c.Wait() // read fails at the end of the input
	})
	if _, err := out.Read(make([]byte, 1)); err != nil {
		t.Skipf("the kernel has no overlay in a user namespace: %v", err)
	}
	return fmt.Sprintf("/proc/%d/root%s/merged", c.Process.Pid, dir)
}

// A call and a buffer of io_uring can write to a page of a shared mapping after the end of the
// mapping and of the file.
func TestVolumeLimitAfterMapping(t *testing.T) {
	n, source := hookNode(t)
	// Each function holds the page of the mapping, and returns a function that writes to the page.
	holds := map[string]func(t *testing.T, p *pod, file int) (write func(data string)){
		"call": func(t *testing.T, p *pod, file int) func(string) {
			page := p.stall(t)
			end := make(chan Result, 1)
			go func() { end <- p.do(Call{Op: "copy stalled", FD: file, File: page}) }()
			p.must(t, Call{Op: "wait for stall", File: page})
			return func(data string) {
				p.must(t, Call{Op: "resume", File: page, Data: []byte(data)})
				if err := (<-end).err(); err != nil {
					t.Error(err)
				}
			}
		},
		"buffer": func(t *testing.T, p *pod, file int) func(string) {
			err := p.do(Call{Op: "register buffer", FD: file}).err()
			if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EOPNOTSUPP) {
				t.Skipf("the kernel does not register a mapping of a file: %v", err)
			} else if err != nil {
				t.Fatal(err)
			}
			return func(data string) {
				from := p.must(t, Call{Op: "file", Data: []byte(data)}).N
				p.must(t, Call{Op: "read into buffer", FD: file, File: from})
			}
		},
	}
	files := map[string]func(t *testing.T, dir string) string{
		"volume":  func(_ *testing.T, dir string) string { return dir },
		"overlay": overlay,
	}
	for hold, start := range holds {
		for name, mount := range files {
			for _, flags := range volumeScopes(n) {
				t.Run(fmt.Sprintf("%s %s %d", hold, name, flags), func(t *testing.T) {
					dir := makeVolume(t)
					p := n.governed(t, fmt.Sprintf("%s-%s-%d", hold, name, flags), flags, volumeLimits(t, dir, noSecret))
					path := filepath.Join(mount(t, dir), "file")
					send := n.secrets(t, p, source)
					file := p.openForWrite(t, path)
					p.must(t, Call{Op: "map", FD: file})
					write := start(t, p, file)
					p.must(t, Call{Op: "unmap", FD: file})
					p.must(t, Call{Op: "close", FD: file})
					send("after the end of the mapping", false)
					write("public")
					if data, err := os.ReadFile(path); err != nil || !strings.HasPrefix(string(data), "public") {
						t.Errorf("the file has %q, %v after the last write, want %q", data, err, "public")
					}
				})
			}
		}
	}
}

// A named pipe keeps a page of the pod that wrote to it. The pod can change this page after it
// closed the pipe.
func TestVolumeLimitAfterPipe(t *testing.T) {
	n, source := hookNode(t)
	for _, method := range []string{"sendfile", "vmsplice"} {
		dir := makeVolume(t)
		path := filepath.Join(dir, "pipe")
		if err := unix.Mkfifo(path, 0o600); err != nil {
			t.Fatal(err)
		}
		writer, reader := n.governed(t, method+"-writer", 0, volumeLimits(t, dir, noSecret)), n.governed(t, method+"-reader", 0)
		send := n.secrets(t, writer, source)
		in := reader.must(t, Call{Op: "open file", Path: path, Type: unix.O_NONBLOCK}).N
		out := writer.openForWrite(t, path)
		page := writer.file(t, "public")
		writer.must(t, Call{Op: method, FD: out, File: page, Value: len("public")})
		writer.must(t, Call{Op: "close", FD: out})
		send(method+": after the end of the pipe", false)
		writer.write(t, page, "change")
		if got := reader.must(t, Call{Op: "read", FD: in}).Data; string(got) != "change" {
			t.Errorf("%s: the reader got %q from the pipe, want the later data of the writer", method, got)
		}
		n.Join(writer.slot, secret)
		writer.mustNotOpenForWrite(t, path, method+" with the label secret")
	}
}

// The label can be over the bounds while the file is open: a refused join can have changed it,
// and in TaskScope a different process can have it. The next data with this label must not
// arrive.
func TestVolumeLimitWithHighLabel(t *testing.T) {
	n, source := hookNode(t)
	for _, flags := range volumeScopes(n) {
		dir := makeVolume(t)
		path := filepath.Join(dir, "file")
		p := n.governed(t, fmt.Sprintf("client%d", flags), flags, volumeLimits(t, dir, noSecret))
		client, remote := open(t, p.process, source, unix.SOCK_STREAM)
		send := func() {
			if err := remote.send("secret"); err != nil {
				t.Fatal(err)
			}
		}
		writer := p.process
		if flags == TaskScope {
			writer = p.spawn(t)
			send()
			client.mustReceive(t, "secret")
		}
		file := writer.openForWrite(t, path)
		if flags != TaskScope {
			n.Join(p.slot, secret)
		}
		send()
		// In TaskScope, the packet arrives, and the hook refuses the read.
		r := client.p.do(Call{Op: "recvmsg", FD: client.fd, Timeout: silence})
		if err := r.err(); !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EPERM) {
			t.Errorf("flags %d: received %q, %v, want an error", flags, r.Data, err)
		}
		writer.must(t, Call{Op: "close", FD: file})
		client.mustReceive(t, "secret")
		p.mustNotOpenForWrite(t, path, fmt.Sprintf("flags %d", flags))
	}
}

// secrets returns a function that sends data with the label secret to p, and then removes the
// label from p.
func (n *node) secrets(t *testing.T, p *pod, source *process) (send func(when string, arrives bool)) {
	t.Helper()
	client, remote := open(t, p.process, source, unix.SOCK_DGRAM)
	return func(when string, arrives bool) {
		t.Helper()
		if err := remote.send("secret"); err != nil {
			t.Fatal(err)
		}
		if !arrives {
			client.mustNotReceive(t, when)
		} else if got, _, err := client.receive(); err != nil || got != "secret" {
			t.Errorf("%s: received %q, %v", when, got, err)
		}
		l := n.at(p.slot)
		l.direct.reset()
		l.all.reset()
	}
}

var permitsSecret = Bounds{
	Enforce: lattice.Guard{MaxSecrecy: secret.Secrecy, AllowedCompartments: ^uint64(0)},
	Audit:   lattice.Unguarded,
	Rule:    10,
}

func TestSetLimits(t *testing.T) {
	n, source := hookNode(t)
	a, b := makeVolume(t), makeVolume(t)
	limits := func(boundsA, boundsB Bounds) Limits {
		return Limits{Volumes: map[uint64]Bounds{device(t, a): boundsA, device(t, b): boundsB}}
	}
	p := n.governed(t, "client", 0, limits(noSecret, Bounds{}))
	send := n.secrets(t, p, source)
	set := func(l Limits) {
		t.Helper()
		if err := n.SetLimits(p.id, p.slot, l); err != nil {
			t.Fatal(err)
		}
	}
	pathA, pathB := filepath.Join(a, "file"), filepath.Join(b, "file")
	send("without an open file", true)
	p.openForWrite(t, pathB)
	send("with a file of the volume without a guard", true)
	file := p.openForWrite(t, pathA)
	send("with a file of each volume", false)
	set(limits(permitsSecret, Bounds{}))
	send("after higher bounds", true)
	set(limits(noSecret, Bounds{}))
	send("after lower bounds", false)
	n.load(t)
	set(limits(noSecret, Bounds{}))
	p.must(t, Call{Op: "close", FD: file})
	send("after the end of the file of the volume with a guard", true)
	set(limits(noSecret, noSecret))
	send("after the first guard of the second volume, with a file from before", false)
	set(Limits{})
	n.Join(p.slot, secret)
	p.openForWrite(t, pathA)
	send("after the end of the guards", true)

	p = n.governed(t, "both", 0, limits(permitsSecret, noSecret))
	send = n.secrets(t, p, source)
	n.Join(p.slot, secret)
	p.openForWrite(t, pathA)
	p.mustNotOpenForWrite(t, pathB, "with the label secret")
	send("after a refused open in the second volume", true)

	n.Join(p.slot, secret)
	n.load(t)
	set(limits(permitsSecret, noSecret))
	if n.Exceeded(p.slot) {
		t.Error("after a restart, Exceeded() = true in a pod without a file of the second volume")
	}
	send("after a restart", true)
	n.cfg.MaxPods *= 2
	n.load(t)
	n.resetLimits(p.slot) // The pod can have opened the file after the copy of the limits.
	set(limits(permitsSecret, noSecret))
	send("after a restart with a different number of slots", false)
}

// The first call writes the bounds of some volumes and then fails. The second call must not
// forget that the pod can have files from before.
func TestSetLimitsAfterError(t *testing.T) {
	n, source := hookNode(t)
	limits := volumeLimits(t, makeVolume(t), noSecret)
	p := n.governed(t, "client", 0, limits)
	second, third := device(t, makeVolume(t)), device(t, makeVolume(t))
	volumes := n.core.Maps[coreMapVolumeLimits]
	fill(t, volumes, func(i uint32) coreVolumeKey { return coreVolumeKey{Dev: i} })
	if err := volumes.Delete(coreVolumeKey{Dev: 0}); err != nil {
		t.Fatal(err)
	}

	limits.Volumes[second], limits.Volumes[third] = noSecret, noSecret
	if err := n.SetLimits(p.id, p.slot, limits); !errors.Is(err, unix.E2BIG) {
		t.Fatalf("SetLimits() with space for one volume = %v, want E2BIG", err)
	}
	for _, dev := range []uint64{second, third} { // the order of the writes is random
		if err := volumes.Lookup(volumeKey(p.id, dev), new(coreVolumeLimits)); err != nil {
			delete(limits.Volumes, dev)
		}
	}
	n.resetLimits(p.slot) // A program that read the old bounds can have changed the limits.
	if err := n.SetLimits(p.id, p.slot, limits); err != nil {
		t.Fatal(err)
	}
	n.secrets(t, p, source)("after the second call", false)
}

// These changes do not examine the limits, and the pod can have a writable file.
func TestExceeded(t *testing.T) {
	n, _ := hookNode(t)
	dir, labeled := makeVolume(t), makeVolume(t)
	setLimits := func(p *pod) error { return n.SetLimits(p.id, p.slot, volumeLimits(t, dir, noSecret)) }
	for _, tt := range []struct {
		name   string
		flags  uint32
		bounds Bounds                                           // of the new pod
		start  func(t *testing.T, p *pod) (change func() error) // runs before the open of the file
	}{
		{name: "label", bounds: noSecret, start: func(_ *testing.T, p *pod) func() error {
			return func() error { n.Join(p.slot, secret); return nil }
		}},
		{name: "bounds", bounds: permitsSecret, start: func(_ *testing.T, p *pod) func() error {
			n.Join(p.slot, secret)
			return func() error { return setLimits(p) }
		}},
		{name: "scope", flags: TaskScope, bounds: noSecret, start: func(t *testing.T, p *pod) func() error {
			if err := n.SetVolume(p.id, device(t, labeled), secret); err != nil {
				t.Fatal(err)
			}
			p.spawn(t).must(t, Call{Op: "open", Path: filepath.Join(labeled, "file")})
			return func() error { return n.SetPod(p.id, Pod{Slot: p.slot, Policy: policyID}) }
		}},
		{name: "end of a different pod", start: func(t *testing.T, p *pod) func() error {
			if n.caps.SkipsTracing {
				t.Skip("the kernel can skip the programs for connections between pods")
			}
			sender := n.governed(t, "sender", 0)
			local, _, _ := openUnix(t, sender.process, p.process, unix.SOCK_STREAM)
			if err := local.send("data"); err != nil {
				t.Fatal(err)
			}
			if err := setLimits(p); err != nil {
				t.Fatal(err)
			}
			n.Join(sender.slot, secret)
			return func() error { return n.DeletePod(sender.id) }
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if tt.flags == TaskScope && !n.caps.TaskScope {
				t.Skip("the kernel does not support TaskScope")
			}
			p := n.governed(t, strings.ReplaceAll(tt.name, " ", "-"), tt.flags, volumeLimits(t, dir, tt.bounds))
			change := tt.start(t, p)
			p.openForWrite(t, filepath.Join(dir, "file"))
			if n.Exceeded(p.slot) {
				t.Error("Exceeded() = true before the change, want false")
			}
			if err := change(); err != nil {
				t.Fatal(err)
			}
			if got, again := n.Exceeded(p.slot), n.Exceeded(p.slot); !got || again {
				t.Errorf("Exceeded() = %t and then %t after the change, want true and false", got, again)
			}
		})
	}
	p := n.governed(t, "client", 0, volumeLimits(t, dir, noSecret))
	p.must(t, Call{Op: "close", FD: p.openForWrite(t, filepath.Join(dir, "file"))})
	n.Join(p.slot, secret)
	if n.Exceeded(p.slot) {
		t.Error("Exceeded() = true without an open file, want false")
	}
}

// The limit stays until the end of the pod if the programs do not see each file.
func TestVolumeLimitForAllData(t *testing.T) {
	withoutHooks := func(_ *Config, c *Capabilities) { c.Hooks, c.TaskScope = HooksNone, false }
	hidden := func(string) Limits { return Limits{Hidden: noSecret} }
	for _, tt := range []struct {
		name    string
		options []nodeOption
		limits  func(dir string) Limits
		running bool // before its limits
	}{
		{name: "hidden volume", limits: hidden},
		{name: "node without process hooks", options: []nodeOption{withoutHooks}, limits: hidden},
		{name: "running pod", limits: func(dir string) Limits { return volumeLimits(t, dir, noSecret) }, running: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			n, source := volumeNode(t, tt.options...)
			if n.caps.Hooks == HooksNone && len(tt.options) == 0 {
				t.Skip(noHooks)
			}
			dir := makeVolume(t)
			p := n.pod(t, "client", "burstable")
			limits, entry := tt.limits(dir), Pod{Slot: 40, Policy: policyID}
			set := func(l Limits) {
				t.Helper()
				if err := n.SetLimits(p.id, entry.Slot, l); err != nil {
					t.Fatal(err)
				}
			}
			n.Reset(entry.Slot)
			if !tt.running {
				set(limits)
			}
			if err := n.SetPod(p.id, entry); err != nil {
				t.Fatal(err)
			}
			p.slot = entry.Slot
			if tt.running {
				set(limits)
			}
			send := n.secrets(t, p, source)
			send("without an open file", false)
			set(volumeLimits(t, dir, noSecret))
			send("after the same bounds", false)
			set(limits)
			n.load(t)
			set(Limits{})
			send("after the end of the guard", true)
		})
	}
}

// The kernel can release a file after the end of its pod, when a different pod has the slot. The
// agent can also delete a pod after the registration of the next one.
func TestVolumeLimitOfNextPod(t *testing.T) {
	n, source := hookNode(t)
	keeper := n.external(t, "keeper")
	dir := makeVolume(t)
	path := filepath.Join(dir, "file")
	for _, late := range []bool{false, true} {
		first := n.governed(t, fmt.Sprintf("first-%t", late), 0, volumeLimits(t, dir, noSecret))
		file := first.openForWrite(t, path)
		kept := keeper.must(t, Call{Op: "inherit", FD: file, Value: first.pid}).N
		first.must(t, Call{Op: "close", FD: file})
		deleteFirst := func() {
			if err := n.DeletePod(first.id); err != nil {
				t.Fatal(err)
			}
		}
		if !late {
			deleteFirst()
		}
		second := n.pod(t, fmt.Sprintf("second-%t", late), "burstable")
		n.register(t, second, Pod{Slot: first.slot, Policy: policyID}, volumeLimits(t, dir, noSecret))
		send := n.secrets(t, second, source)
		send("without an open file", true)
		own := second.openForWrite(t, path)
		keeper.must(t, Call{Op: "close", FD: kept})
		if late {
			deleteFirst()
		}
		send("with an open file, after the end of the file of the first pod", false)
		second.must(t, Call{Op: "close", FD: own})
		send("after the last file", true)
	}
}

// The registration of a pod can stop after SetLimits. A different pod can then get its slot.
func TestSetLimitsWithOtherSlot(t *testing.T) {
	n, source := hookNode(t)
	dir := makeVolume(t)
	path, limits := filepath.Join(dir, "file"), volumeLimits(t, dir, noSecret)
	first, second := n.pod(t, "first", "burstable"), n.pod(t, "second", "burstable")
	if err := n.SetLimits(first.id, 40, Limits{Hidden: noSecret}); err != nil {
		t.Fatal(err)
	}
	n.register(t, first, Pod{Slot: 41, Policy: policyID}, limits)
	n.register(t, second, Pod{Slot: 40, Policy: policyID}, limits)
	sendSecond := n.secrets(t, second, source)
	sendSecond("the second pod without an open file", true)
	second.openForWrite(t, path)
	sendFirst := n.secrets(t, first, source)
	file := first.openForWrite(t, path)
	sendFirst("the first pod with an open file", false)
	first.must(t, Call{Op: "close", FD: file})
	sendFirst("the first pod after the end of its file", true)
	sendSecond("the second pod with an open file", false)
}

// A process can open files while the agent ends the limits, and the pod can get a guard again.
func TestDeleteLimits(t *testing.T) {
	n, _ := hookNode(t)
	dir := makeVolume(t)
	limits := volumeLimits(t, dir, noSecret)
	for i := range 10 { // a program can add a file during each step of DeleteLimits
		p := n.governed(t, fmt.Sprintf("client%d", i), 0, limits)
		opened := make(chan Result, 1)
		go func() { opened <- p.do(Call{Op: "open files", Path: filepath.Join(dir, "file"), Value: 1 << 16}) }()
		eventually(t, "the first file", func() bool {
			var w coreWriter
			found, err := contains(n.core.Maps[coreMapWriters], p.id, &w)
			return err == nil && found && w.Files > 0
		})
		if err := n.DeleteLimits(p.id, p.slot); err != nil {
			t.Fatal(err)
		}
		if err := (<-opened).err(); err != nil && !errors.Is(err, unix.EPERM) { // without its limits, the pod cannot write
			t.Fatal(err)
		}
		if n.Join(p.slot, secret); n.Exceeded(p.slot) {
			t.Fatal("after DeleteLimits(), Exceeded() = true, want false")
		}
		if err := n.SetLimits(p.id, p.slot, limits); err != nil {
			t.Fatal(err)
		}
		if !n.Exceeded(p.slot) {
			t.Fatal("after new limits, Exceeded() = false in a pod with files from before")
		}
	}
}

// onlyAudit reports the label secret, and refuses nothing.
var onlyAudit = Bounds{Enforce: lattice.Unguarded, Audit: noSecret.Enforce, Rule: noSecret.Rule}

func TestVolumeAudit(t *testing.T) {
	n, source := hookNode(t)
	dir := makeVolume(t)
	path := filepath.Join(dir, "file")
	reader, writer := n.governed(t, "reader", 0, volumeLimits(t, dir, onlyAudit)), n.governed(t, "writer", 0, volumeLimits(t, dir, onlyAudit))
	file := reader.openForWrite(t, path)
	n.secrets(t, reader, source)("with an open file", true)
	reader.must(t, Call{Op: "close", FD: file})
	n.Join(writer.slot, secret)
	writer.must(t, Call{Op: "close", FD: writer.openForWrite(t, path)})
	for _, p := range []*pod{reader, writer} {
		n.event(t, func(e Event) bool {
			return e.Kind == EventViolation && !e.Blocked && e.CgroupID == p.id && e.Rule == onlyAudit.Rule && e.Label == secret
		})
	}
	if n.caps.TaskScope {
		n.governed(t, "tasks", TaskScope, volumeLimits(t, dir, onlyAudit)).must(t, Call{Op: "clone", Type: unix.CLONE_FILES})
	}
}

// The label of a different volume is also a limit for the pod.
func TestVolumeLimitForOtherVolume(t *testing.T) {
	n, _ := hookNode(t)
	for _, flags := range volumeScopes(n) {
		guarded, labeled := makeVolume(t), makeVolume(t)
		p := n.governed(t, fmt.Sprintf("client%d", flags), flags, volumeLimits(t, guarded, noSecret))
		if err := n.SetVolume(p.id, device(t, labeled), secret); err != nil {
			t.Fatal(err)
		}
		read := Call{Op: "open", Path: filepath.Join(labeled, "file")}
		file := p.openForWrite(t, filepath.Join(guarded, "file"))
		if err := p.do(read).err(); !errors.Is(err, unix.EPERM) {
			t.Errorf("flags %d: open() of a volume with the label secret = %v, want EPERM", flags, err)
		}
		p.must(t, Call{Op: "close", FD: p.openForWrite(t, filepath.Join(guarded, "file"))}) // The label did not change.
		p.must(t, Call{Op: "close", FD: file})
		p.must(t, read)
		p.mustNotOpenForWrite(t, filepath.Join(guarded, "file"), fmt.Sprintf("flags %d", flags))
	}
}

// In TaskScope, a process can get a file from a different process that has a lower label.
func TestVolumeFileFromOtherProcess(t *testing.T) {
	n, source := hookNode(t)
	if !n.caps.TaskScope {
		t.Skip("the kernel does not support TaskScope")
	}
	dir := makeVolume(t)
	p := n.governed(t, "client", TaskScope, volumeLimits(t, dir, noSecret))
	other := n.governed(t, "other", TaskScope)
	reader := p.spawn(t)
	client, remote := open(t, reader, source, unix.SOCK_STREAM)
	if err := remote.send("secret"); err != nil {
		t.Fatal(err)
	}
	client.mustReceive(t, "secret")
	local, peer, _ := openUnix(t, p.process, reader, unix.SOCK_STREAM)
	for flags, want := range map[int]error{unix.O_RDONLY: nil, unix.O_RDWR: unix.EPERM} {
		file := p.must(t, Call{Op: "open file", Path: filepath.Join(dir, "file"), Type: flags}).N
		p.must(t, Call{Op: "sendfd", FD: local.fd, Data: []byte("file"), Value: file})
		if got := reader.must(t, Call{Op: "recvfd", FD: peer.fd}).N >= 0; got != (want == nil) {
			t.Errorf("flags %#x: the process got the file from a message = %t", flags, got)
		}
		if err := reader.do(Call{Op: "inherit", FD: file, Value: p.pid}).err(); !errors.Is(err, want) {
			t.Errorf("flags %#x: pidfd_getfd() = %v, want %v", flags, err, want)
		}
	}
	// Later, one of two processes with the same files could get a file that the other one opens.
	clone := Call{Op: "clone", Type: unix.CLONE_FILES}
	if err := p.do(clone).err(); !errors.Is(err, unix.EPERM) {
		t.Errorf("clone(CLONE_FILES) = %v, want EPERM", err)
	}
	p.must(t, Call{Op: "clone"})
	other.must(t, clone)
}

// A pod can get a file that it did not open. The end of this file ends the limits only if no
// other pod has the entry for the file.
func TestVolumeFileFromOtherPod(t *testing.T) {
	n, source := hookNode(t)
	dir := makeVolume(t)
	for sender, p := range map[*process]*pod{
		n.external(t, "node"): n.governed(t, "first", 0, volumeLimits(t, dir, noSecret)),
		n.governed(t, "sender", 0, volumeLimits(t, dir, noSecret)).process: n.governed(t, "second", 0, volumeLimits(t, dir, noSecret)),
	} {
		send := n.secrets(t, p, source)
		file := sender.openForWrite(t, filepath.Join(dir, "file"))
		inherited := p.must(t, Call{Op: "inherit", FD: file, Value: sender.pid}).N
		send("with a file from "+sender.name, false)
		sender.must(t, Call{Op: "close", FD: file})
		send("after the end of the file in "+sender.name, false)
		p.must(t, Call{Op: "close", FD: p.openForWrite(t, filepath.Join(dir, "file"))})
		send("with the file from "+sender.name+", after the end of an own file", false)
		p.must(t, Call{Op: "close", FD: inherited})
		send("after the end of the file from "+sender.name, sender.name == "node")
	}
}

// The data that ends a handshake arrives before the accepted socket exists.
func TestVolumeLimitDuringHandshake(t *testing.T) {
	n, _ := hookNode(t)
	if !n.caps.TaskScope {
		t.Skip("the kernel does not support TaskScope")
	}
	dir := makeVolume(t)
	path := filepath.Join(dir, "file")
	p := n.governed(t, "client", TaskScope, volumeLimits(t, dir, noSecret))
	listener := p.deferred(t)
	upstream := n.dial(t, n.wire(t, p), p, listener.addr(t), secret)
	file := p.openForWrite(t, path)
	if err := upstream.send("secret"); err != nil {
		t.Fatal(err)
	}
	listener.mustNotAccept(t, "with an open file")
	p.must(t, Call{Op: "close", FD: file})
	conn, _ := listener.accept(t)
	conn.mustReceive(t, "secret")
	p.mustNotOpenForWrite(t, path, "after the secret")
}

// Before the hooks for extended attributes, the kernel copies the name and the value.
func TestVolumeAttributeDuringCopy(t *testing.T) {
	n, _ := hookNode(t)
	for part, value := range []string{"value", "name"} {
		dir := makeVolume(t)
		p := n.governed(t, value, 0, volumeLimits(t, dir, noSecret))
		page := p.stall(t)
		set := make(chan Result, 1)
		go func() {
			set <- p.do(Call{Op: "set stalled attribute", Path: filepath.Join(dir, "file"), File: page, Type: part})
		}()
		p.must(t, Call{Op: "wait for stall", File: page})
		n.Join(p.slot, secret)
		p.must(t, Call{Op: "resume", File: page, Data: []byte(newAttribute + "\x00x")})
		if err := (<-set).err(); !errors.Is(err, unix.EPERM) {
			t.Errorf("setxattr() with a label that changes during the copy of the %s = %v, want EPERM", value, err)
		}
	}
}
