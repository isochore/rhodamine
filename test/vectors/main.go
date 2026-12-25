// Command vectors writes ed25519.json, envelope.json, and node_key.json, which the
// Go and Rust tests read. Run it from the root of the repository: go run ./test/vectors.
// With UPDATE_VECTORS=1, the test matches_the_vector in crates/wire/src/receipt.rs
// writes receipt.json. The files dictionary.json, label.json, and sink.json are written
// by hand.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"slices"

	"filippo.io/edwards25519"
	"google.golang.org/protobuf/proto"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/pkg/lattice"
)

type signatureCase struct {
	Name      string `json:"name"`
	PublicKey string `json:"public_key"`
	Message   string `json:"message"`
	Signature string `json:"signature"`
	Valid     bool   `json:"valid"`
}

type label struct {
	Secrecy      uint8  `json:"secrecy"`
	Integrity    uint8  `json:"integrity"`
	Flags        uint16 `json:"flags"`
	Lineage      uint32 `json:"lineage"`
	Compartments uint64 `json:"compartments"`
}

type key struct {
	Node        string `json:"node"`
	Usage       string `json:"usage"`
	Epoch       uint32 `json:"epoch"`
	Seed        string `json:"seed"`
	PublicKey   string `json:"public_key"`
	NotBeforeMs int64  `json:"not_before_ms"`
	NotAfterMs  int64  `json:"not_after_ms"`
}

type nodeKey struct {
	Node      string `json:"node"`
	Usage     string `json:"usage"`
	Epoch     uint32 `json:"epoch"`
	Seed      string `json:"seed"`
	PublicKey string `json:"public_key"`
	Proof     string `json:"proof"`
}

type step struct {
	Header  string `json:"header"`
	Binding string `json:"binding"`
	NowMs   int64  `json:"now_ms"`
	Label   *label `json:"label,omitempty"`
	Error   string `json:"error,omitempty"`
}

type verifyCase struct {
	Name      string `json:"name"`
	MaxNonces int    `json:"max_nonces"`
	Steps     []step `json:"steps"`
}

const (
	dir = "test/vectors"
	t0  = int64(1_800_000_000_000)
	day = int64(24 * 60 * 60 * 1000)
)

// order is the order of the base point of Ed25519.
var order, _ = new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)

func main() {
	write("ed25519.json", signatureCases())
	write("envelope.json", envelopes())
	write("node_key.json", nodeKeys())
}

func write(name string, v any) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), append(b, '\n'), 0o644); err != nil {
		log.Fatal(err)
	}
}

func seed(name string) []byte {
	s := sha256.Sum256([]byte("rhodamine test vector " + name))
	return s[:]
}

func signatureCases() []signatureCase {
	priv := ed25519.NewKeyFromSeed(seed("signature"))
	pub := []byte(priv.Public().(ed25519.PublicKey))
	message := []byte("rhodamine")
	signature := ed25519.Sign(priv, message)
	secret := secretScalar(priv)
	var cases []signatureCase
	add := func(name string, pub, message, signature []byte, valid bool) {
		cases = append(cases, signatureCase{name, hex.EncodeToString(pub), hex.EncodeToString(message), hex.EncodeToString(signature), valid})
	}
	add("valid", pub, message, signature, true)
	add("other_message", pub, []byte("rhodamina"), signature, false)
	add("other_key", ed25519.NewKeyFromSeed(seed("other")).Public().(ed25519.PublicKey), message, signature, false)
	add("short_signature", pub, message, signature[:63], false)

	s := new(big.Int).Add(scalar(signature[32:]), order)
	add("scalar_not_reduced", pub, message, slices.Concat(signature[:32], littleEndian(s)), false)

	// The commitment is a point of small order, and S makes the equation correct.
	commit := func(commitment string, pub, message []byte) []byte {
		r, _ := hex.DecodeString(commitment)
		k := sha512.Sum512(slices.Concat(r, pub, message))
		s := new(big.Int).Mul(scalar(k[:]), secret)
		return slices.Concat(r, littleEndian(s.Mod(s, order)))
	}
	add("commitment_of_small_order", pub, message, commit("0100000000000000000000000000000000000000000000000000000000000000", pub, message), false)
	// More encodings of the same point.
	for _, c := range []string{
		"0100000000000000000000000000000000000000000000000000000000000080",
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
	} {
		add("commitment_not_canonical_"+c[:2]+c[62:], pub, message, commit(c, pub, message), false)
	}
	// The public key plus a point of order 8. For one message in 8, the equation is
	// correct for a given commitment of small order.
	small, _ := hex.DecodeString("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05")
	mixed := new(edwards25519.Point).Add(point(pub), point(small)).Bytes()
	for _, c := range []string{
		"0000000000000000000000000000000000000000000000000000000000000000",
		"0000000000000000000000000000000000000000000000000000000000000080",
		"0100000000000000000000000000000000000000000000000000000000000000",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	} {
		message, signature := forge(mixed, func(message []byte) []byte { return commit(c, mixed, message) })
		add("commitment_of_small_order_"+c[:2]+c[62:], mixed, message, signature, false)
	}
	// With a usual commitment, the same message in 8 is valid. A verifier that multiplies the
	// equation by 8 accepts each message.
	other := ed25519.NewKeyFromSeed(seed("other"))
	sign := func(message []byte) []byte {
		signature := commit(hex.EncodeToString(other[32:]), mixed, message)
		s := new(big.Int).Add(scalar(signature[32:]), secretScalar(other))
		return slices.Concat(signature[:32], littleEndian(s.Mod(s, order)))
	}
	message, signature = forge(mixed, sign)
	add("key_with_part_of_small_order", mixed, message, signature, true)
	add("correct_only_times_8", mixed, []byte("rhodamine"), sign([]byte("rhodamine")), false)

	// R = [s]B is correct when the challenge is a multiple of the order of the key.
	signature = slices.Concat(pub, littleEndian(new(big.Int).Mod(secret, order)))
	for _, y := range []string{
		"0000000000000000000000000000000000000000000000000000000000000000",
		"0100000000000000000000000000000000000000000000000000000000000000",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	} {
		weak, _ := hex.DecodeString(y)
		for _, sign := range []byte{0, 0x80} {
			weak[31] |= sign
			message, signature := forge(weak, func([]byte) []byte { return signature })
			add("key_of_small_order_"+hex.EncodeToString(weak[:1])+hex.EncodeToString(weak[31:]), weak, message, signature, false)
		}
	}
	return cases
}

// forge finds a message for which crypto/ed25519 accepts the signature.
func forge(pub []byte, sign func(message []byte) []byte) (message, signature []byte) {
	for i := range uint32(1000) {
		message = binary.BigEndian.AppendUint32(nil, i)
		signature = sign(message)
		if ed25519.Verify(pub, message, signature) {
			return message, signature
		}
	}
	log.Fatalf("no forged signature for the key %x", pub)
	return nil, nil
}

func secretScalar(key ed25519.PrivateKey) *big.Int {
	h := sha512.Sum512(key.Seed())
	h[0] &= 248
	h[31] = h[31]&127 | 64
	return scalar(h[:32])
}

func point(b []byte) *edwards25519.Point {
	p, err := new(edwards25519.Point).SetBytes(b)
	if err != nil {
		log.Fatal(err)
	}
	return p
}

func scalar(b []byte) *big.Int {
	b = bytes.Clone(b)
	slices.Reverse(b)
	return new(big.Int).SetBytes(b)
}

func littleEndian(n *big.Int) []byte {
	b := n.FillBytes(make([]byte, 32))
	slices.Reverse(b)
	return b
}

func envelopes() any {
	keys := []key{
		{Node: "node-a", Usage: "LIVE", Epoch: 7, NotBeforeMs: t0 - 60_000, NotAfterMs: t0 + 30*60_000},
		{Node: "node-a", Usage: "STORED", Epoch: 3, NotBeforeMs: t0 - 60_000, NotAfterMs: t0 + 7*day},
		{Node: "node-b", Usage: "LIVE", Epoch: 7, NotBeforeMs: t0 - 60_000, NotAfterMs: t0 + 30*60_000},
	}
	for i := range keys {
		k := &keys[i]
		s := seed(k.Node + k.Usage)
		k.Seed = hex.EncodeToString(s)
		k.PublicKey = hex.EncodeToString(ed25519.NewKeyFromSeed(s).Public().(ed25519.PublicKey))
	}
	private := func(node, usage string) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(seed(node + usage)) }

	payload := sha256.Sum256([]byte("payload"))
	nonce := [16]byte{0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f}
	httpBinding := sha256.Sum256([]byte("http\nPOST\nledger.finance:8080\n/v1/payouts?dry=1"))
	responseBinding := sha256.Sum256(append([]byte("response\n"), nonce[:]...))
	bindings := map[string]map[string]string{
		"http":     {"method": "POST", "authority": "ledger.finance:8080", "path": "/v1/payouts?dry=1", "want": hex.EncodeToString(httpBinding[:])},
		"response": {"nonce": hex.EncodeToString(nonce[:]), "want": hex.EncodeToString(responseBinding[:])},
	}
	bindMessage := func(name, topic, eventID string) [32]byte {
		input := []byte("message\n")
		for _, field := range []string{topic, eventID} {
			input = append(binary.BigEndian.AppendUint32(input, uint32(len(field))), field...)
		}
		want := sha256.Sum256(append(input, payload[:]...))
		bindings[name] = map[string]string{"topic": topic, "event_id": eventID, "payload_digest": hex.EncodeToString(payload[:]), "want": hex.EncodeToString(want[:])}
		return want
	}
	messageBinding := bindMessage("message", "claims.new", "event-1")
	bindMessage("message_newline_in_topic", "claims\nnew", "event-1")
	bindMessage("message_newline_in_event_id", "claims", "new\nevent-1")

	// 10.96.0.10:8080
	destination := slices.Concat(make([]byte, 10), []byte{0xff, 0xff, 10, 96, 0, 10, 0x1f, 0x90})

	taint := lattice.Label{Secrecy: 192, Integrity: 64, Flags: 2<<8 | lattice.FlagClamped, Lineage: 0x80000001, Compartments: 1<<63 | 1<<5 | 1}
	live := func() *pb.FlowEnvelope {
		b := taint.Bytes()
		return &pb.FlowEnvelope{
			Usage: pb.Usage_USAGE_LIVE, KeyEpoch: 7, Label: b[:], IssuedAtUnixMs: t0, Nonce: nonce[:], BindingSha256: httpBinding[:],
			SourceWorkloadId: "spiffe://cluster.local/ns/claims-prod/sa/triage", AttestingNodeId: "node-a",
			Destination: destination,
		}
	}
	// signed applies change, signs with the key, and then applies tamper.
	signed := func(priv ed25519.PrivateKey, change, tamper func(*pb.FlowEnvelope)) string {
		e := live()
		if change != nil {
			change(e)
		}
		if err := lattice.Sign(priv, e); err != nil {
			log.Fatal(err)
		}
		if tamper != nil {
			tamper(e)
		}
		return header(e)
	}
	nodeA, nodeB, storage := private("node-a", "LIVE"), private("node-b", "LIVE"), private("node-a", "STORED")
	good := signed(nodeA, nil, nil)
	// In a tunnel, a MAC takes the place of the signature.
	tunnelKey := seed("tunnel")
	mac := hmac.New(sha256.New, tunnelKey)
	mac.Write(signedBytes(live()))
	sealed := signed(nodeA, nil, func(e *pb.FlowEnvelope) { e.Signature = mac.Sum(nil) })
	accept := func(h string, binding [32]byte, now int64, l lattice.Label) step {
		want := label(l)
		return step{Header: h, Binding: hex.EncodeToString(binding[:]), NowMs: now, Label: &want}
	}
	reject := func(h string, now int64, reason lattice.VerifyError) step {
		return step{Header: h, Binding: hex.EncodeToString(httpBinding[:]), NowMs: now, Error: string(reason)}
	}
	withLabel := func(l lattice.Label) func(*pb.FlowEnvelope) {
		return func(e *pb.FlowEnvelope) { b := l.Bytes(); e.Label = b[:] }
	}
	stored := signed(storage, func(e *pb.FlowEnvelope) {
		e.Usage, e.KeyEpoch, e.BindingSha256, e.Destination = pb.Usage_USAGE_STORED, 3, messageBinding[:], nil
	}, nil)
	previous := taint
	previous.Flags = 1 << 8
	previous.Compartments = 1<<0 | 1<<1 | 1<<2 | 1<<40
	translated := previous
	translated.Flags = 2 << 8
	translated.Compartments = 1<<0 | 1<<4 | 1<<2 | 1<<40

	cases := []verifyCase{
		{"live", 8, []step{accept(good, httpBinding, t0, taint)}},
		{"live_with_padding", 8, []step{accept(good+"==", httpBinding, t0, taint)}},
		{"live_at_the_end_of_the_window", 8, []step{accept(good, httpBinding, t0+5000, taint)}},
		{"live_at_the_start_of_the_window", 8, []step{accept(good, httpBinding, t0-5000, taint)}},
		{"live_too_old", 8, []step{reject(good, t0+5001, lattice.ErrClock)}},
		{"live_too_early", 8, []step{reject(good, t0-5001, lattice.ErrClock)}},
		{"live_before_the_key", 8, []step{reject(signed(nodeA, func(e *pb.FlowEnvelope) { e.IssuedAtUnixMs = t0 - 65_001 }, nil), t0-65_001, lattice.ErrClock)}},
		{"response", 8, []step{accept(signed(nodeA, func(e *pb.FlowEnvelope) {
			e.Usage, e.BindingSha256, e.Destination = pb.Usage_USAGE_RESPONSE, responseBinding[:], nil
		}, nil), responseBinding, t0, taint)}},
		{"stored_is_valid_for_days_and_more_than_once", 1, []step{
			accept(stored, messageBinding, t0+6*day, taint), accept(stored, messageBinding, t0+6*day, taint),
		}},
		{"stored_after_the_retention_time", 8, []step{{Header: stored, Binding: hex.EncodeToString(messageBinding[:]), NowMs: t0 + 7*day + 1, Error: string(lattice.ErrKeyExpired)}}},
		{"stored_from_the_future", 8, []step{{Header: stored, Binding: hex.EncodeToString(messageBinding[:]), NowMs: t0 - 5001, Error: string(lattice.ErrClock)}}},
		{"replay", 8, []step{
			accept(good, httpBinding, t0-5000, taint), reject(good, t0-5000, lattice.ErrReplay), reject(good, t0+5000, lattice.ErrReplay),
		}},
		{"replay_after_the_cache_rotates", 8, []step{
			accept(signed(nodeA, func(e *pb.FlowEnvelope) { e.IssuedAtUnixMs, e.Nonce = t0-10_000, make([]byte, 16) }, nil), httpBinding, t0-10_000, taint),
			accept(good, httpBinding, t0-5000, taint), reject(good, t0+5000, lattice.ErrReplay),
		}},
		{"same_nonce_from_a_different_node", 8, []step{
			accept(signed(nodeB, func(e *pb.FlowEnvelope) { e.AttestingNodeId = "node-b" }, nil), httpBinding, t0, taint), accept(good, httpBinding, t0, taint),
		}},
		{"full_cache", 1, []step{
			accept(good, httpBinding, t0, taint),
			reject(signed(nodeA, func(e *pb.FlowEnvelope) { e.Nonce = make([]byte, 16) }, nil), t0, lattice.ErrReplayCacheFull),
			accept(signed(nodeA, func(e *pb.FlowEnvelope) { e.IssuedAtUnixMs = t0 + 30_000 }, nil), httpBinding, t0+30_000, taint),
		}},
		{"rejected_envelope_does_not_use_its_nonce", 8, []step{
			reject(signed(nodeA, nil, func(e *pb.FlowEnvelope) { e.Signature[40] ^= 1 }), t0, lattice.ErrSignature), accept(good, httpBinding, t0, taint),
		}},
		{"changed_label", 8, []step{reject(signed(nodeA, nil, func(e *pb.FlowEnvelope) { e.Label[0] = 0 }), t0, lattice.ErrSignature)}},
		{"changed_workload", 8, []step{reject(signed(nodeA, nil, func(e *pb.FlowEnvelope) { e.SourceWorkloadId += "x" }), t0, lattice.ErrSignature)}},
		{"changed_node", 8, []step{reject(signed(nodeA, nil, func(e *pb.FlowEnvelope) { e.AttestingNodeId = "node-b" }), t0, lattice.ErrSignature)}},
		{"changed_destination", 8, []step{reject(signed(nodeA, nil, func(e *pb.FlowEnvelope) { e.Destination = slices.Concat(destination[:17], []byte{0x91}) }), t0, lattice.ErrSignature)}},
		{"removed_destination", 8, []step{reject(signed(nodeA, nil, func(e *pb.FlowEnvelope) { e.Destination = nil }), t0, lattice.ErrSignature)}},
		{"no_destination", 8, []step{accept(signed(nodeA, func(e *pb.FlowEnvelope) { e.Destination = nil }, nil), httpBinding, t0, taint)}},
		{"no_signature", 8, []step{reject(signed(nodeA, nil, func(e *pb.FlowEnvelope) { e.Signature = nil }), t0, lattice.ErrSignature)}},
		{"mac_of_a_tunnel", 8, []step{reject(sealed, t0, lattice.ErrSignature)}},
		{"other_binding", 8, []step{reject(signed(nodeA, func(e *pb.FlowEnvelope) { e.BindingSha256 = responseBinding[:] }, nil), t0, lattice.ErrBinding)}},
		{"other_key_epoch", 8, []step{reject(signed(nodeA, func(e *pb.FlowEnvelope) { e.KeyEpoch = 6 }, nil), t0, lattice.ErrUnknownKey)}},
		{"other_node", 8, []step{reject(signed(nodeA, func(e *pb.FlowEnvelope) { e.AttestingNodeId = "node-c" }, nil), t0, lattice.ErrUnknownKey)}},
		{"live_with_the_storage_key", 8, []step{reject(signed(storage, func(e *pb.FlowEnvelope) { e.KeyEpoch = 3 }, nil), t0, lattice.ErrUnknownKey)}},
		{"live_after_the_key_expires", 8, []step{reject(signed(nodeA, func(e *pb.FlowEnvelope) { e.IssuedAtUnixMs = t0 + 30*60_000 }, nil), t0+30*60_000+1, lattice.ErrKeyExpired)}},
		{"previous_dictionary_epoch", 8, []step{accept(signed(nodeA, withLabel(previous), nil), httpBinding, t0, translated)}},
		{"old_dictionary_epoch", 8, []step{reject(signed(nodeA, withLabel(taint.WithEpoch(0)), nil), t0, lattice.ErrDictionaryEpoch)}},
		{"new_dictionary_epoch", 8, []step{reject(signed(nodeA, withLabel(taint.WithEpoch(3)), nil), t0, lattice.ErrDictionaryEpoch)}},
		{"reserved_flag_is_ignored", 8, []step{accept(signed(nodeA, func(e *pb.FlowEnvelope) { e.Label[3] |= 1 }, nil), httpBinding, t0, taint)}},
		{"other_version", 8, []step{reject(signed(nodeA, nil, func(e *pb.FlowEnvelope) { e.Version = 2 }), t0, lattice.ErrMalformed)}},
		{"unknown_usage", 8, []step{reject(signed(nodeA, nil, func(e *pb.FlowEnvelope) { e.Usage = 3 }), t0, lattice.ErrMalformed)}},
		{"negative_usage", 8, []step{reject(signed(nodeA, nil, func(e *pb.FlowEnvelope) { e.Usage = -1 }), t0, lattice.ErrMalformed)}},
		{"short_label", 8, []step{reject(signed(nodeA, nil, func(e *pb.FlowEnvelope) { e.Label = e.Label[:15] }), t0, lattice.ErrMalformed)}},
		{"short_nonce", 8, []step{reject(signed(nodeA, nil, func(e *pb.FlowEnvelope) { e.Nonce = nil }), t0, lattice.ErrMalformed)}},
		{"long_binding", 8, []step{reject(signed(nodeA, nil, func(e *pb.FlowEnvelope) { e.BindingSha256 = make([]byte, 33) }), t0, lattice.ErrMalformed)}},
		{"short_destination", 8, []step{reject(signed(nodeA, nil, func(e *pb.FlowEnvelope) { e.Destination = destination[12:] }), t0, lattice.ErrMalformed)}},
		{"response_with_a_destination", 8, []step{reject(signed(nodeA, nil, func(e *pb.FlowEnvelope) { e.Usage = pb.Usage_USAGE_RESPONSE }), t0, lattice.ErrMalformed)}},
		{"stored_with_a_destination", 8, []step{reject(signed(nodeA, nil, func(e *pb.FlowEnvelope) { e.Usage = pb.Usage_USAGE_STORED }), t0, lattice.ErrMalformed)}},
		{"smallest_time", 8, []step{reject(signed(nodeA, func(e *pb.FlowEnvelope) { e.IssuedAtUnixMs = -1 << 63 }, nil), t0, lattice.ErrClock)}},
		{"line_break_in_workload", 8, []step{reject(signed(nodeA, nil, func(e *pb.FlowEnvelope) { e.SourceWorkloadId += "\r\nx: y" }), t0, lattice.ErrMalformed)}},
		{"space_in_node", 8, []step{reject(signed(nodeA, nil, func(e *pb.FlowEnvelope) { e.AttestingNodeId = "node-a " }), t0, lattice.ErrMalformed)}},
		{"not_base64", 8, []step{reject("*"+good[1:], t0, lattice.ErrMalformed)}},
		{"two_values", 8, []step{reject(good+","+good, t0, lattice.ErrMalformed)}},
		{"not_protobuf", 8, []step{reject("////", t0, lattice.ErrMalformed)}},
		{"empty", 8, []step{reject("", t0, lattice.ErrMalformed)}},
	}
	return map[string]any{
		"keys": keys,
		"dictionary": map[string]any{
			"epoch": 2, "bits": map[string]int{"CustomerPII": 0, "PaymentCard": 4, "Legal": 1},
			// ProductionSecrets has no current bit, and bit 40 never had a name.
			"previous_epoch": 1, "previous_bits": map[string]int{"CustomerPII": 0, "PaymentCard": 1, "ProductionSecrets": 2},
		},
		"bindings":     bindings,
		"signed_bytes": hex.EncodeToString(signedBytes(live())),
		"tunnel":       map[string]string{"key": hex.EncodeToString(tunnelKey), "header": sealed},
		"verify":       cases,
	}
}

func header(e *pb.FlowEnvelope) string {
	b, err := proto.Marshal(e)
	if err != nil {
		log.Fatal(err)
	}
	return base64.RawStdEncoding.EncodeToString(b)
}

// signedBytes builds the byte string of docs/internals/envelope.md for the first case,
// without the code that it tests.
func signedBytes(e *pb.FlowEnvelope) []byte {
	var b bytes.Buffer
	b.WriteString("rhodamine/flow/v1\x00")
	b.WriteByte(0)
	b.Write([]byte{0, 0, 0, 7})
	b.Write(e.Label)
	b.Write(binary.BigEndian.AppendUint64(nil, uint64(e.IssuedAtUnixMs)))
	b.Write(e.Nonce)
	b.Write(e.BindingSha256)
	b.Write([]byte{0, byte(len(e.SourceWorkloadId))})
	b.WriteString(e.SourceWorkloadId)
	b.Write([]byte{0, 6})
	b.WriteString("node-a")
	b.Write([]byte{0, 18})
	b.Write(e.Destination)
	return b.Bytes()
}

func nodeKeys() []nodeKey {
	keys := []nodeKey{
		{Node: "node-a", Usage: "LIVE", Epoch: 0x01020304},
		{Node: "node-a", Usage: "STORED", Epoch: 7},
		{Node: "nœud-b", Usage: "LIVE", Epoch: 7},
	}
	for i := range keys {
		k := &keys[i]
		s := seed("node key " + k.Node + k.Usage)
		priv := ed25519.NewKeyFromSeed(s)
		message := append([]byte("rhodamine/node-key/v1\x00"), byte(pb.Usage_value["USAGE_"+k.Usage]))
		message = append(binary.BigEndian.AppendUint32(message, k.Epoch), k.Node...)
		k.Seed = hex.EncodeToString(s)
		k.PublicKey = hex.EncodeToString(priv.Public().(ed25519.PublicKey))
		k.Proof = hex.EncodeToString(ed25519.Sign(priv, message))
	}
	return keys
}
