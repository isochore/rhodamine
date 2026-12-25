//go:build linux

package datapath

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// withoutTracing detaches all tracing programs that are not a process hook from each new node.
var withoutTracing bool

// The process hooks must be sufficient for the labels. A kernel that always skips the
// other tracing programs is the worst case of a kernel that can skip them.
func TestWithoutTracingPrograms(t *testing.T) {
	withoutTracing = true
	defer func() { withoutTracing = false }()
	for name, test := range map[string]func(*testing.T){
		"new process":                 TestTaskScope,
		"new program":                 TestTaskScopeExec,
		"waiting reader":              TestTaskScopeBlockedReader,
		"label during a send":         TestTaskScopeLabelDuringSend,
		"second message":              TestTaskScopeSecondMessage,
		"restart during a send":       TestTaskScopeSendDuringRestart,
		"shared socket":               TestTaskScopeSharedSocket,
		"shared pages":                TestTaskScopeSharedPages,
		"end of the entries":          TestTaskScopeCleanup,
		"volume":                      TestVolume,
		"closed guard":                TestClosedGuard,
		"datagram":                    TestUnixSocket,
		"datagram of a process":       TestUnixSocketTaskScope,
		"datagram with a file":        TestUnixSocketWithFile,
		"second datagram with a file": TestUnixSocketWithFileInSecondMessage,
		"connect after a file":        TestUnixSocketConnectAfterFile,
		"late datagram":               TestUnixSocketWaitingReader,
		"end of the connections":      TestUnixSocketCleanup,
		"keys":                        TestKeysOfPods,
	} {
		t.Run(name, test)
	}
}

func detachTracing(t testing.TB, d *Datapath) {
	t.Helper()
	if d.caps.TaskScope {
		if err := transact(d.pinPath, d.attachLateTasks); err != nil {
			t.Fatal(err)
		}
	}
	spec, err := loadCore()
	if err != nil {
		t.Fatal(err)
	}
	programs := map[ebpf.ProgramID]bool{}
	for name, p := range d.core.Programs {
		if spec.Programs[name].Type != ebpf.Tracing {
			continue
		}
		info, err := p.Info()
		if err != nil {
			t.Fatal(err)
		}
		id, _ := info.ID()
		programs[id] = true
		if err := os.Remove(filepath.Join(d.pinPath, linkDir, name)); err != nil {
			t.Fatal(err)
		}
	}
	eventually(t, "the end of the links", func() bool {
		links := new(link.Iterator)
		defer links.Close()
		for links.Next() {
			if info, err := links.Link.Info(); err == nil && programs[info.Program] {
				return false
			}
		}
		return links.Err() == nil
	})
}

// The kernel skips a program if a different thread stopped in it on the same CPU.
func TestSkippedRuns(t *testing.T) {
	n := unixNode(t)
	spec, err := loadCore()
	if err != nil {
		t.Fatal(err)
	}
	volume := makeVolume(t)
	client := n.governed(t, "client", 0)
	if err := n.SetVolume(client.id, device(t, volume), secret); err != nil {
		t.Fatal(err)
	}
	hooks, tracing := uint64(0), uint64(0)
	const quiet, limit = 3, 60 // seconds
	for second := range limit {
		if second >= quiet && (tracing > 0) == n.caps.SkipsTracing && (hooks > 0) == n.caps.SkipsHooks {
			break
		}
		client.must(t, Call{Op: "crowd", Calls: []Call{
			{Op: "open", Path: filepath.Join(volume, "file")},
			{Op: "socketpair"},
		}})
		skipped, err := n.SkippedRuns()
		if err != nil {
			t.Fatal(err)
		}
		hooks, tracing = 0, 0
		for name, runs := range skipped {
			if spec.Programs[name].Type == ebpf.LSM {
				hooks += runs
			} else {
				tracing += runs
			}
		}
	}
	t.Logf("skipped runs: %d of process hooks, %d of tracing programs", hooks, tracing)
	if (tracing > 0) != n.caps.SkipsTracing || (hooks > 0) != n.caps.SkipsHooks {
		t.Errorf("the capabilities are %+v", n.caps)
	}
}
