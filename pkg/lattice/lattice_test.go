package lattice

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"testing/quick"
	"time"

	"filippo.io/edwards25519"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
)

type labelJSON struct {
	Secrecy, Integrity uint8
	Flags              uint16
	Lineage            uint32
	Compartments       uint64
}

type guardJSON struct {
	MaxSecrecy          uint8  `json:"max_secrecy"`
	MinIntegrity        uint8  `json:"min_integrity"`
	AllowedCompartments uint64 `json:"allowed_compartments"`
	Closed              bool   `json:"closed"`
}

type transformJSON struct {
	MinSecrecy   uint8 `json:"min_secrecy"`
	MaxIntegrity uint8 `json:"max_integrity"`
	Removable    uint64
}

func readVectors(t *testing.T, name string, v any) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("../../test/vectors", name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestLabelVectors(t *testing.T) {
	var v struct {
		Join      []struct{ A, B, Want labelJSON }
		Satisfies []struct {
			Label labelJSON
			Guard guardJSON
			Want  bool
		}
		Meet  []struct{ A, B, Want guardJSON }
		Bytes []struct {
			Label labelJSON
			Want  string
		}
		Lineage []struct {
			Source string
			Want   uint32
		}
		Declassify []struct {
			Label                labelJSON
			Permitted, Requested transformJSON
			Want                 labelJSON
		}
	}
	readVectors(t, "label.json", &v)
	for _, c := range v.Join {
		if got := Label(c.A).Join(Label(c.B)); got != Label(c.Want) {
			t.Errorf("%+v.Join(%+v) = %+v, want %+v", c.A, c.B, got, c.Want)
		}
	}
	for _, c := range v.Satisfies {
		if got := Label(c.Label).Satisfies(Guard(c.Guard)); got != c.Want {
			t.Errorf("%+v.Satisfies(%+v) = %v, want %v", c.Label, c.Guard, got, c.Want)
		}
	}
	for _, c := range v.Meet {
		if got := Guard(c.A).Meet(Guard(c.B)); got != Guard(c.Want) {
			t.Errorf("%+v.Meet(%+v) = %+v, want %+v", c.A, c.B, got, c.Want)
		}
	}
	for _, c := range v.Bytes {
		got := Label(c.Label).Bytes()
		if hex.EncodeToString(got[:]) != c.Want {
			t.Errorf("%+v.Bytes() = %x, want %s", c.Label, got, c.Want)
		}
	}
	for _, c := range v.Lineage {
		if got := Lineage(c.Source); got != c.Want {
			t.Errorf("Lineage(%q) = %#x, want %#x", c.Source, got, c.Want)
		}
	}
	for _, c := range v.Declassify {
		if got := Declassify(Label(c.Label), Transform(c.Permitted).Meet(Transform(c.Requested))); got != Label(c.Want) {
			t.Errorf("Declassify(%+v, %+v, %+v) = %+v, want %+v", c.Label, c.Permitted, c.Requested, got, c.Want)
		}
	}
}

func TestSignatureVectors(t *testing.T) {
	var v []struct {
		Name               string
		PublicKey          string `json:"public_key"`
		Message, Signature string
		Valid              bool
	}
	readVectors(t, "ed25519.json", &v)
	for _, c := range v {
		pub, message, signature := unhex(t, c.PublicKey), unhex(t, c.Message), unhex(t, c.Signature)
		if got := VerifyStrict(pub, message, signature); got != c.Valid {
			t.Errorf("%s: VerifyStrict() = %v, want %v", c.Name, got, c.Valid)
		}
		key, ok := newVerifyingKey(pub)
		if got := ok && key.verify(message, signature); got != c.Valid {
			t.Errorf("%s: verify() = %v, want %v", c.Name, got, c.Valid)
		}
	}
}

// Each key and each commitment is a point with a known scalar, plus a point of small
// order. Thus a part of the signatures is valid, also for keys with such a part.
func TestVerifyIsAsStrictAsVerifyStrict(t *testing.T) {
	var small []*edwards25519.Point
	for _, y := range []string{
		"0100000000000000000000000000000000000000000000000000000000000000",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"0000000000000000000000000000000000000000000000000000000000000000",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
	} {
		p, err := new(edwards25519.Point).SetBytes(unhex(t, y))
		if err != nil {
			t.Fatal(err)
		}
		small = append(small, p, new(edwards25519.Point).Negate(p))
	}
	random := rand.New(rand.NewChaCha8([32]byte{}))
	scalar := func(b []byte) *edwards25519.Scalar {
		s, err := new(edwards25519.Scalar).SetUniformBytes(b)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	point := func() (*edwards25519.Scalar, []byte) {
		b := make([]byte, 64)
		if random.IntN(8) != 0 {
			for i := range b {
				b[i] = byte(random.Uint32())
			}
		}
		s := scalar(b)
		p := new(edwards25519.Point).ScalarBaseMult(s)
		return s, p.Add(p, small[random.IntN(len(small))]).Bytes()
	}
	valid := 0
	for i := range 2000 {
		message := binary.BigEndian.AppendUint32(nil, uint32(i))
		secret, pub := point()
		nonce, commitment := point()
		h := sha512.Sum512(slices.Concat(commitment, pub, message))
		all := slices.Concat(pub, commitment, new(edwards25519.Scalar).MultiplyAdd(scalar(h[:]), secret, nonce).Bytes())
		if random.IntN(2) == 0 {
			all[random.IntN(len(all))] = byte(random.Uint32())
		}
		pub, signature := all[:32], all[32:]
		want := VerifyStrict(pub, message, signature)
		key, ok := newVerifyingKey(pub)
		if got := ok && key.verify(message, signature); got != want {
			t.Errorf("verify(%x, %x, %x) = %v, want %v", pub, message, signature, got, want)
		}
		if want {
			valid++
		}
	}
	if valid < 100 {
		t.Errorf("%d valid signatures, want 100 or more", valid)
	}
}

func TestEnvelopeVectors(t *testing.T) {
	var v struct {
		Keys []struct {
			Node, Usage string
			Epoch       uint32
			Seed        string
			PublicKey   string `json:"public_key"`
			NotBeforeMs int64  `json:"not_before_ms"`
			NotAfterMs  int64  `json:"not_after_ms"`
		}
		Dictionary struct {
			Epoch         uint32
			Bits          map[string]uint32
			PreviousEpoch uint32            `json:"previous_epoch"`
			PreviousBits  map[string]uint32 `json:"previous_bits"`
		}
		Bindings struct {
			HTTP struct{ Method, Authority, Path, Want string }
		}
		SignedBytes string `json:"signed_bytes"`
		Verify      []struct {
			Name      string
			MaxNonces int `json:"max_nonces"`
			Steps     []struct {
				Header, Binding string
				NowMs           int64 `json:"now_ms"`
				Label           labelJSON
				Error           string
			}
		}
	}
	readVectors(t, "envelope.json", &v)

	h := v.Bindings.HTTP
	if got := HTTPBinding(h.Method, h.Authority, h.Path); hex.EncodeToString(got[:]) != h.Want {
		t.Errorf("HTTPBinding() = %x, want %s", got, h.Want)
	}

	first, err := DecodeHeader(v.Verify[0].Steps[0].Header)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := signedBytes(first); err != nil || hex.EncodeToString(got) != v.SignedBytes {
		t.Errorf("signedBytes() = %x, %v, want %s", got, err, v.SignedBytes)
	}
	want := first.Signature
	if err := Sign(ed25519.NewKeyFromSeed(unhex(t, v.Keys[0].Seed)), first); err != nil || string(first.Signature) != string(want) {
		t.Errorf("Sign() = %x, %v, want %x", first.Signature, err, want)
	}

	for _, c := range v.Verify {
		t.Run(c.Name, func(t *testing.T) {
			verifier := NewVerifier(c.MaxNonces)
			for _, k := range v.Keys {
				if err := verifier.SetKey(&pb.PublicKey{
					Node: k.Node, Usage: pb.Usage(pb.Usage_value["USAGE_"+k.Usage]), Epoch: k.Epoch, Key: unhex(t, k.PublicKey),
					NotBeforeUnixMs: k.NotBeforeMs, NotAfterUnixMs: k.NotAfterMs,
				}); err != nil {
					t.Fatal(err)
				}
			}
			if err := verifier.SetDictionary(&pb.Dictionary{
				Epoch: v.Dictionary.Epoch, Bits: v.Dictionary.Bits,
				PreviousEpoch: v.Dictionary.PreviousEpoch, PreviousBits: v.Dictionary.PreviousBits,
			}); err != nil {
				t.Fatal(err)
			}
			for i, s := range c.Steps {
				var got Label
				e, err := DecodeHeader(s.Header)
				if err == nil {
					got, err = verifier.Verify(e, [32]byte(unhex(t, s.Binding)), time.UnixMilli(s.NowMs))
				}
				var wantErr error
				if s.Error != "" {
					wantErr = VerifyError(s.Error)
				}
				if !errors.Is(err, wantErr) || got != Label(s.Label) {
					t.Errorf("step %d: Verify() = %+v, %v, want %+v, %v", i, got, err, s.Label, wantErr)
				}
			}
		})
	}
}

func TestVerifierRejectsBadConfiguration(t *testing.T) {
	v := NewVerifier(1)
	key := func(usage pb.Usage, key []byte) *pb.PublicKey {
		return &pb.PublicKey{Node: "n", Usage: usage, Key: key}
	}
	good := ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey)
	for name, k := range map[string]*pb.PublicKey{
		"nil": nil, "response_usage": key(pb.Usage_USAGE_RESPONSE, good), "short": key(0, good[:31]), "small_order": key(0, make([]byte, 32)),
	} {
		if v.SetKey(k) == nil {
			t.Errorf("SetKey(%s) = nil, want an error", name)
		}
	}
	for _, d := range []*pb.Dictionary{{Bits: map[string]uint32{"a": 64}}, {PreviousEpoch: 1, PreviousBits: map[string]uint32{"a": 64}}} {
		if v.SetDictionary(d) == nil {
			t.Errorf("SetDictionary(%v) = nil, want an error", d)
		}
	}
}

func TestSetKeyAgain(t *testing.T) {
	v := NewVerifier(1)
	set := func(seed byte) *multiples {
		t.Helper()
		pub := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, 32)).Public().(ed25519.PublicKey)
		if err := v.SetKey(&pb.PublicKey{Node: "n", Key: pub}); err != nil {
			t.Fatal(err)
		}
		got := v.keys[keyID{node: "n"}].public
		if !pub.Equal(got.encoded) {
			t.Errorf("key after SetKey(%x) = %x", pub, got.encoded)
		}
		return got.negative()
	}
	first := set(1)
	if set(1) != first {
		t.Error("SetKey() with a known key calculated its multiples again")
	}
	if set(2) == first {
		t.Error("SetKey() with a different key kept the multiples")
	}
}

func TestDeletedKey(t *testing.T) {
	priv := ed25519.NewKeyFromSeed(make([]byte, 32))
	now := time.UnixMilli(1_800_000_000_000)
	v := NewVerifier(8)
	if err := v.SetKey(&pb.PublicKey{Node: "n", Epoch: 1, Key: priv.Public().(ed25519.PublicKey), NotAfterUnixMs: now.UnixMilli()}); err != nil {
		t.Fatal(err)
	}
	b, binding := Bottom.Bytes(), HTTPBinding("GET", "a", "/")
	e := &pb.FlowEnvelope{KeyEpoch: 1, Label: b[:], IssuedAtUnixMs: now.UnixMilli(), Nonce: make([]byte, 16), BindingSha256: binding[:], AttestingNodeId: "n"}
	if err := Sign(priv, e); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(e, binding, now); err != nil {
		t.Fatalf("Verify() = %v", err)
	}
	v.DeleteKey("n", pb.Usage_USAGE_LIVE, 1)
	if _, err := v.Verify(e, binding, now); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("Verify() after DeleteKey() = %v, want %v", err, ErrUnknownKey)
	}
}

func TestNonceCacheAfterTheClockMovesBack(t *testing.T) {
	const start = int64(1_800_000_000_000)
	c := &NewVerifier(100).nonces
	first := [16]byte{0xff}
	if err := c.insert(first, start); err != nil {
		t.Fatal(err)
	}
	now := start - time.Hour.Milliseconds()
	if err := c.insert(first, now); !errors.Is(err, ErrReplay) {
		t.Errorf("insert() of a used nonce = %v, want %v", err, ErrReplay)
	}
	for i := range 1000 {
		id := [16]byte{byte(i), byte(i >> 8)}
		if err := c.insert(id, now+int64(i)*1000); err != nil {
			t.Fatalf("insert() %d seconds after the change = %v", i, err)
		}
	}
}

func TestAmbiguousDictionaryEpoch(t *testing.T) {
	d, err := newDictionary(&pb.Dictionary{Epoch: 257, Bits: map[string]uint32{"a": 5}, PreviousEpoch: 1, PreviousBits: map[string]uint32{"a": 3}})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := d.translate(Label{Flags: 1 << 8, Compartments: 1 << 3}); err != nil || got.Compartments != 1<<3|1<<5 {
		t.Errorf("translate() = %#x, %v, want the bits of both epochs", got.Compartments, err)
	}
}

func TestAlgebra(t *testing.T) {
	// The join of flags is not idempotent, so compare with the flags that a join keeps.
	joined := func(l Label) Label { l.Flags &= FlagClamped; return l }
	below := func(a, b Label) bool {
		return a.Satisfies(Guard{MaxSecrecy: b.Secrecy, MinIntegrity: b.Integrity, AllowedCompartments: b.Compartments})
	}
	for name, law := range map[string]any{
		"commutative": func(a, b Label) bool { return a.Join(b) == b.Join(a) },
		"associative": func(a, b, c Label) bool { return a.Join(b).Join(c) == a.Join(b.Join(c)) },
		"idempotent":  func(a Label) bool { return a.Join(a) == joined(a) },
		"identity":    func(a Label) bool { return a.Join(Bottom) == joined(a) },
		"upper_bound": func(a, b Label) bool { return below(a, a.Join(b)) && below(b, a.Join(b)) },
		"monotonic": func(a, b Label, g Guard) bool {
			return !a.Join(b).Satisfies(g) || a.Satisfies(g) && b.Satisfies(g)
		},
		"join_and_guard": func(a, b Label, g Guard) bool {
			return a.Join(b).Satisfies(g) == (a.Satisfies(g) && b.Satisfies(g))
		},
		"meet":      func(a Label, g, h Guard) bool { return a.Satisfies(g.Meet(h)) == (a.Satisfies(g) && a.Satisfies(h)) },
		"unguarded": func(a Label) bool { return a.Satisfies(Unguarded) },
		"clamp": func(a Label, permitted, requested Transform) bool {
			got := Declassify(a, permitted.Meet(requested))
			return below(got, a) &&
				got.Secrecy >= min(a.Secrecy, permitted.MinSecrecy) &&
				got.Integrity <= max(a.Integrity, permitted.MaxIntegrity) &&
				a.Compartments&^got.Compartments&^permitted.Removable == 0
		},
		"clamp_without_request": func(a Label, permitted Transform) bool {
			return Declassify(a, permitted.Meet(AnyTransform)) == Declassify(a, permitted)
		},
		"bytes_round_trip": func(a Label) bool { a.Flags &^= flagReserved; return LabelFromBytes(a.Bytes()) == a },
		"proto_round_trip": func(a Label, g Guard) bool {
			gotLabel, errLabel := LabelFromProto(a.Proto())
			gotGuard, errGuard := GuardFromProto(g.Proto())
			return errLabel == nil && errGuard == nil && gotLabel == a && gotGuard == g
		},
	} {
		if err := quick.Check(law, &quick.Config{MaxCount: 2000}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestProtoRange(t *testing.T) {
	for _, l := range []*pb.Label{{Secrecy: 256}, {Integrity: 256}, {Flags: 1 << 16}} {
		if _, err := LabelFromProto(l); err == nil {
			t.Errorf("LabelFromProto(%v) = nil error, want an error", l)
		}
	}
	for _, g := range []*pb.Guard{{MaxSecrecy: 256}, {MinIntegrity: 256}} {
		if _, err := GuardFromProto(g); err == nil {
			t.Errorf("GuardFromProto(%v) = nil error, want an error", g)
		}
	}
	if l, err := LabelFromProto(nil); err != nil || l != Bottom {
		t.Errorf("LabelFromProto(nil) = %+v, %v, want Bottom", l, err)
	}
	if g, err := GuardFromProto(nil); err != nil || g != Unguarded {
		t.Errorf("GuardFromProto(nil) = %+v, %v, want Unguarded", g, err)
	}
}

func FuzzDecodeHeader(f *testing.F) {
	f.Add("CAEQABgH")
	f.Add("")
	f.Fuzz(func(t *testing.T, value string) {
		if e, err := DecodeHeader(value); err == nil {
			if _, err := NewVerifier(1).Verify(e, [32]byte{}, time.UnixMilli(0)); err == nil {
				t.Errorf("Verify(%q) without keys = nil error", value)
			}
		}
	})
}

func BenchmarkSignAndVerify(b *testing.B) {
	priv := ed25519.NewKeyFromSeed(make([]byte, 32))
	binding := HTTPBinding("GET", "a", "/")
	for b.Loop() {
		label := Bottom.Bytes()
		e := &pb.FlowEnvelope{Label: label[:], Nonce: make([]byte, 16), BindingSha256: binding[:], AttestingNodeId: "n"}
		if err := Sign(priv, e); err != nil {
			b.Fatal(err)
		}
		v := NewVerifier(1)
		if err := v.SetKey(&pb.PublicKey{Node: "n", Key: priv.Public().(ed25519.PublicKey)}); err != nil {
			b.Fatal(err)
		}
		if _, err := v.Verify(e, binding, time.UnixMilli(0)); err != nil {
			b.Fatal(err)
		}
	}
}
