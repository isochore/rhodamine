package controller

import (
	"bytes"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/event"

	"github.com/isoyuki/laminar/api/v1alpha1"
)

func TestMergeKeys(t *testing.T) {
	const day = 24 * time.Hour
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	r := &registry{opts: Options{EmergencyValidity: day, StorageRetention: 7 * day}}
	key := func(usage v1alpha1.KeyUsage, epoch int64, content string, left time.Duration, retired bool) v1alpha1.NodeKey {
		return v1alpha1.NodeKey{
			Usage: usage, Epoch: epoch, PublicKey: []byte(content), Retired: retired,
			NotBefore: metav1.NewTime(now), NotAfter: metav1.NewTime(now.Add(left)),
		}
	}
	live := func(epoch int64, content string, left time.Duration, retired bool) v1alpha1.NodeKey {
		return key(v1alpha1.KeyLive, epoch, content, left, retired)
	}
	var many []v1alpha1.NodeKey
	for i := range int64(maxNodeKeys) {
		many = append(many, key(v1alpha1.KeyStored, i, "s", time.Duration(i+1)*time.Hour, true))
	}
	tests := []struct {
		name          string
		old, reported []v1alpha1.NodeKey
		want          []v1alpha1.NodeKey
	}{
		{"first", nil, []v1alpha1.NodeKey{live(1, "a", 0, false)}, []v1alpha1.NodeKey{live(1, "a", day, false)}},
		{
			"rotation",
			[]v1alpha1.NodeKey{live(1, "a", 20*time.Hour, false)},
			[]v1alpha1.NodeKey{live(2, "b", 0, false)},
			[]v1alpha1.NodeKey{live(2, "b", day, false), live(1, "a", 10*time.Minute, true)},
		},
		{
			"stored_rotation",
			[]v1alpha1.NodeKey{key(v1alpha1.KeyStored, 1, "a", 8*day, false)},
			[]v1alpha1.NodeKey{key(v1alpha1.KeyStored, 2, "b", 0, false)},
			[]v1alpha1.NodeKey{key(v1alpha1.KeyStored, 2, "b", 8*day, false), key(v1alpha1.KeyStored, 1, "a", 7*day, true)},
		},
		{
			"other_usage_stays",
			[]v1alpha1.NodeKey{key(v1alpha1.KeyStored, 1, "s", 6*day, false)},
			[]v1alpha1.NodeKey{live(1, "a", 0, false)},
			[]v1alpha1.NodeKey{key(v1alpha1.KeyStored, 1, "s", 6*day, false), live(1, "a", day, false)},
		},
		{"new_stream", []v1alpha1.NodeKey{live(1, "a", 20*time.Hour, false)}, []v1alpha1.NodeKey{live(1, "a", 0, false)}, []v1alpha1.NodeKey{live(1, "a", 20*time.Hour, false)}},
		{"new_stream_after_outage", []v1alpha1.NodeKey{live(1, "a", time.Hour, false)}, []v1alpha1.NodeKey{live(1, "a", 0, false)}, []v1alpha1.NodeKey{live(1, "a", day, false)}},
		{"restart_with_same_epoch", []v1alpha1.NodeKey{live(1, "a", 20*time.Hour, false)}, []v1alpha1.NodeKey{live(1, "b", 0, false)}, []v1alpha1.NodeKey{live(1, "b", day, false)}},
		{"ended", []v1alpha1.NodeKey{live(1, "a", 0, true)}, []v1alpha1.NodeKey{live(2, "b", 0, false)}, []v1alpha1.NodeKey{live(2, "b", day, false)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := r.merge("n", tt.old, tt.reported, now)
			if !slices.EqualFunc(got, tt.want, func(a, b v1alpha1.NodeKey) bool {
				return a.Usage == b.Usage && a.Epoch == b.Epoch && string(a.PublicKey) == string(b.PublicKey) && a.Retired == b.Retired && a.NotAfter.Equal(&b.NotAfter)
			}) {
				t.Errorf("merge = %+v, want %+v", got, tt.want)
			}
		})
	}

	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(previous)
	got := r.merge("node-a", many[1:], nil, now)
	if len(got) != maxNodeKeys-1 || logs.Len() > 0 {
		t.Errorf("merge below the limit = %d keys with the log %q, want %d keys and no log", len(got), &logs, maxNodeKeys-1)
	}
	got = r.merge("node-a", many, []v1alpha1.NodeKey{live(1, "a", 0, false)}, now)
	if !strings.Contains(logs.String(), "node=node-a removed=1") {
		t.Errorf("log = %q, want the node and one removed key", &logs)
	}
	if len(got) != maxNodeKeys || got[0].Usage != v1alpha1.KeyLive || slices.ContainsFunc(got, func(k v1alpha1.NodeKey) bool { return k.Usage == v1alpha1.KeyStored && k.Epoch == 0 }) {
		t.Errorf("merge above the limit = %d keys, first %s; want %d keys, the new key first, and no key that ends first", len(got), got[0].Usage, maxNodeKeys)
	}
}

func TestRelevantFlowNode(t *testing.T) {
	node := func(geneve bool, conditions ...metav1.Condition) *v1alpha1.FlowNode {
		return &v1alpha1.FlowNode{Status: v1alpha1.FlowNodeStatus{Capabilities: &v1alpha1.NodeCapabilities{Geneve: geneve}, Conditions: conditions}}
	}
	for name, tt := range map[string]struct {
		old, new *v1alpha1.FlowNode
		want     bool
	}{
		"first_report":   {&v1alpha1.FlowNode{}, node(true), true},
		"geneve_ends":    {node(true), node(false), true},
		"only_condition": {node(true), node(true, metav1.Condition{Type: v1alpha1.ConditionConnected}), false},
	} {
		t.Run(name, func(t *testing.T) {
			if got := relevant(event.UpdateEvent{ObjectOld: tt.old, ObjectNew: tt.new}); got != tt.want {
				t.Errorf("relevant = %v, want %v", got, tt.want)
			}
		})
	}
}
