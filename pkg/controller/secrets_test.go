package controller

import (
	"crypto/x509"
	"slices"
	"testing"
	"time"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
)

// The test moves the time in steps of one day. At each step, a client that has the
// bundle from the day before must trust a certificate of each replica.
func TestAuthorityRotation(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var authorities []authority
	var signers []string
	var yesterday string
	for day := range 3 * 365 {
		next, err := rotateAuthorities(authorities, "test", now)
		if err != nil {
			t.Fatal(err)
		}
		if authorities, err = parseAuthorities(encodeAuthorities(next)); err != nil {
			t.Fatal(err)
		}
		if len(authorities) > 2 {
			t.Fatalf("day %d: %d CAs, want 1 or 2", day, len(authorities))
		}
		st := newStore()
		st.publish(&state{authorities: authorities})
		ca := signer(authorities, now)
		if serial := ca.certificate.SerialNumber.String(); !slices.Contains(signers, serial) {
			signers = append(signers, serial)
		}
		if yesterday != "" {
			roots := x509.NewCertPool()
			roots.AppendCertsFromPEM([]byte(yesterday))
			if _, err := ca.certificate.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now.Add(leafLifetime), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
				t.Fatalf("day %d: a client with the old bundle does not trust the signer: %v", day, err)
			}
		}
		yesterday = bundle(authorities)
		now = now.Add(24 * time.Hour)
	}
	if len(signers) < 4 {
		t.Errorf("%d signers in 3 years, want at least 4", len(signers))
	}
}

func TestServerCertificate(t *testing.T) {
	ca, err := newAuthority("test", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	st := newStore()
	leaves := &leafSource{store: st, names: []string{"controller.rhodamine-system.svc"}}
	if _, err := leaves.certificate(nil); err == nil {
		t.Error("certificate returned no error without a CA")
	}
	st.publish(&state{authorities: []authority{ca}})
	first, err := leaves.certificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.certificate)
	if _, err := first.Leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "controller.rhodamine-system.svc"}); err != nil {
		t.Errorf("a client does not trust the certificate: %v", err)
	}
	if second, err := leaves.certificate(nil); err != nil || second != first {
		t.Errorf("the second call returned %p, %v, want the same certificate %p", second, err, first)
	}
	first.Leaf.NotAfter = time.Now().Add(leafLifetime / 3)
	if third, err := leaves.certificate(nil); err != nil || third == first {
		t.Errorf("the call after half of the lifetime returned %p, %v, want a new certificate", third, err)
	}
}

// Senders use the newest key that started. At each time, a node with the keys from
// geneveLead before must accept it.
func TestGeneveRotation(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	keys := rotateGeneveKeys(nil, now)
	history := []map[string]*pb.Resource{}
	epochs := map[uint32]bool{}
	const lag = int(geneveLead/rotationInterval) - 1
	for range 3 * 24 * 60 {
		keys = rotateGeneveKeys(keys, now)
		own := ownSecrets{geneve: keys, emergencyValidity: time.Hour}
		history = append(history, own.geneveResources())
		if len(keys) > 2 {
			t.Fatalf("%v: %d keys, want 1 or 2", now, len(keys))
		}
		// An operator deletes the Secret, and nodes must prefer the new key.
		if old, epoch := keys[len(keys)-1].Epoch, rotateGeneveKeys(nil, now.Add(time.Second))[0].Epoch; epoch <= old {
			t.Fatalf("%v: the epoch after a deletion = %d, want more than %d", now, epoch, old)
		}
		var sender *pb.GeneveKey
		for _, r := range history[len(history)-1] {
			if k := r.GetGeneveKey(); k.NotBeforeUnixMs <= now.UnixMilli() && (sender == nil || k.Epoch > sender.Epoch) {
				sender = k
			}
		}
		epochs[sender.Epoch] = true
		if i := len(history) - 1 - lag; i >= 0 {
			accepted := false
			for _, r := range history[i] {
				k := r.GetGeneveKey()
				accepted = accepted || k.Epoch == sender.Epoch && k.NotAfterUnixMs > now.UnixMilli()
			}
			if !accepted {
				t.Fatalf("%v: a node with old keys does not accept the epoch %d", now, sender.Epoch)
			}
		}
		now = now.Add(rotationInterval)
	}
	if len(epochs) != 3 {
		t.Errorf("%d keys in 3 days, want 3", len(epochs))
	}
}
