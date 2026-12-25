package lattice

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/bits"
	"sync"
	"time"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
)

// ClockSkew is the permitted clock difference between the signer and the
// verifier of a live envelope.
const ClockSkew = 5 * time.Second

// VerifyError is the reason for the rejection of an envelope.
type VerifyError string

// Reasons for the rejection of an envelope.
const (
	ErrMalformed       VerifyError = "malformed"
	ErrUnknownKey      VerifyError = "unknown_key"
	ErrKeyExpired      VerifyError = "key_expired"
	ErrBinding         VerifyError = "binding"
	ErrSignature       VerifyError = "signature"
	ErrClock           VerifyError = "clock"
	ErrDictionaryEpoch VerifyError = "dictionary_epoch"
	ErrReplay          VerifyError = "replay"
	ErrReplayCacheFull VerifyError = "replay_cache_full"
)

func (e VerifyError) Error() string { return "envelope rejected: " + string(e) }

type keyID struct {
	node  string
	usage pb.Usage
	epoch uint32
}

type verificationKey struct {
	public              verifyingKey
	notBefore, notAfter int64
}

// Verifier verifies envelopes with the keys of all nodes. It is safe for
// concurrent use.
type Verifier struct {
	mu         sync.RWMutex
	keys       map[keyID]verificationKey
	dictionary dictionary
	nonces     nonceCache
}

// NewVerifier returns a Verifier that keeps at most maxNonces nonces. It rejects
// live envelopes while the cache is full.
func NewVerifier(maxNonces int) *Verifier {
	return &Verifier{
		keys:   make(map[keyID]verificationKey),
		nonces: nonceCache{capacity: maxNonces, current: make(map[[16]byte]struct{}), previous: make(map[[16]byte]struct{})},
	}
}

// SetKey adds or replaces the key of a node for one usage and epoch.
func (v *Verifier) SetKey(k *pb.PublicKey) error {
	if k.GetUsage() != pb.Usage_USAGE_LIVE && k.GetUsage() != pb.Usage_USAGE_STORED {
		return fmt.Errorf("key of node %q has the usage %v", k.Node, k.Usage)
	}
	id := keyID{k.GetNode(), k.GetUsage(), k.GetEpoch()}
	v.mu.Lock()
	defer v.mu.Unlock()
	known, ok := v.keys[id]
	public := known.public
	// A known key keeps its multiples.
	if !ok || !bytes.Equal(public.encoded, k.GetKey()) {
		if public, ok = newVerifyingKey(k.GetKey()); !ok {
			return fmt.Errorf("key %d of node %q is not a valid Ed25519 public key", k.GetEpoch(), k.GetNode())
		}
	}
	v.keys[id] = verificationKey{public, k.NotBeforeUnixMs, k.NotAfterUnixMs}
	return nil
}

// DeleteKey removes a key.
func (v *Verifier) DeleteKey(node string, usage pb.Usage, epoch uint32) {
	v.mu.Lock()
	defer v.mu.Unlock()
	delete(v.keys, keyID{node, usage, epoch})
}

// SetDictionary sets the dictionary that labels of verified envelopes use.
func (v *Verifier) SetDictionary(d *pb.Dictionary) error {
	parsed, err := newDictionary(d)
	if err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.dictionary = parsed
	return nil
}

// Verify checks e against the binding of the message that carried it. It returns
// the label in the current dictionary epoch, or a VerifyError.
func (v *Verifier) Verify(e *pb.FlowEnvelope, binding [32]byte, now time.Time) (Label, error) {
	message, err := signedBytes(e)
	if err != nil {
		return Label{}, ErrMalformed
	}
	usage := e.Usage
	if usage == pb.Usage_USAGE_RESPONSE {
		usage = pb.Usage_USAGE_LIVE
	}
	v.mu.RLock()
	key, ok := v.keys[keyID{e.AttestingNodeId, usage, e.KeyEpoch}]
	dictionary := v.dictionary
	v.mu.RUnlock()

	nowMs, skew := now.UnixMilli(), ClockSkew.Milliseconds()
	switch {
	case !ok:
		return Label{}, ErrUnknownKey
	case nowMs > key.notAfter:
		return Label{}, ErrKeyExpired
	case binding != [32]byte(e.BindingSha256):
		return Label{}, ErrBinding
	case !key.public.verify(message, e.Signature):
		return Label{}, ErrSignature
	case e.IssuedAtUnixMs > nowMs+skew, e.IssuedAtUnixMs < key.notBefore-skew:
		return Label{}, ErrClock
	case usage == pb.Usage_USAGE_LIVE && e.IssuedAtUnixMs < nowMs-skew:
		return Label{}, ErrClock
	}
	label, err := dictionary.translate(LabelFromBytes([16]byte(e.Label)))
	if err != nil {
		return Label{}, err
	}
	if usage == pb.Usage_USAGE_LIVE {
		if err := v.nonces.insert(replayID(e), nowMs); err != nil {
			return Label{}, err
		}
	}
	return label, nil
}

// replayID includes the node, so that one node cannot use up the nonce of another.
func replayID(e *pb.FlowEnvelope) [16]byte {
	h := sha256.Sum256(append([]byte(e.AttestingNodeId), e.Nonce...))
	return [16]byte(h[:16])
}

// dictionary has the bits that each bit of the previous epoch becomes.
type dictionary struct {
	epoch, previousEpoch uint8
	hasPrevious          bool
	moves                [64]uint64
}

func newDictionary(d *pb.Dictionary) (dictionary, error) {
	out := dictionary{
		epoch:         uint8(d.GetEpoch()),
		previousEpoch: uint8(d.GetPreviousEpoch()),
		hasPrevious:   d.GetPreviousEpoch() != 0,
	}
	var errs []error
	for name, bit := range d.GetBits() {
		if bit > 63 {
			errs = append(errs, fmt.Errorf("compartment %q has the bit %d", name, bit))
		}
	}
	for name, bit := range d.GetPreviousBits() {
		if bit > 63 {
			errs = append(errs, fmt.Errorf("compartment %q had the bit %d", name, bit))
			continue
		}
		if current, ok := d.GetBits()[name]; ok {
			out.moves[bit] |= 1 << (current & 63)
		}
	}
	// A bit without a current name stays, so that a label never becomes weaker.
	for bit := range out.moves {
		if out.moves[bit] == 0 {
			out.moves[bit] = 1 << bit
		}
	}
	return out, errors.Join(errs...)
}

// translate changes l to the current epoch. A label carries only 8 bits of its
// epoch, so if both epochs match, the result has the bits of both.
func (d dictionary) translate(l Label) (Label, error) {
	epoch := uint8(l.Flags >> epochShift)
	var compartments uint64
	if epoch == d.epoch {
		compartments = l.Compartments
	}
	if d.hasPrevious && epoch == d.previousEpoch {
		for rest := l.Compartments; rest != 0; rest &= rest - 1 {
			compartments |= d.moves[bits.TrailingZeros64(rest)]
		}
	} else if epoch != d.epoch {
		return Label{}, ErrDictionaryEpoch
	}
	l.Compartments = compartments
	return l.WithEpoch(uint32(d.epoch)), nil
}

// nonceCache keeps each entry for at least one window and at most two. An
// envelope is valid for less than one window after its first use.
type nonceCache struct {
	mu                sync.Mutex
	capacity          int
	startMs           int64
	current, previous map[[16]byte]struct{}
}

func (c *nonceCache) insert(id [16]byte, nowMs int64) error {
	const windowMs = 2*int64(ClockSkew/time.Millisecond) + 1
	c.mu.Lock()
	defer c.mu.Unlock()
	// If the clock moves back, the entries stay for a new window. Otherwise the
	// cache does not rotate until the clock passes the old start, and it fills up.
	c.startMs = min(c.startMs, nowMs)
	if age := nowMs - c.startMs; age >= windowMs {
		c.current, c.previous = c.previous, c.current
		clear(c.current)
		if age >= 2*windowMs {
			clear(c.previous)
		}
		c.startMs = nowMs
	}
	_, inCurrent := c.current[id]
	_, inPrevious := c.previous[id]
	if inCurrent || inPrevious {
		return ErrReplay
	}
	if len(c.current)+len(c.previous) >= c.capacity {
		return ErrReplayCacheFull
	}
	c.current[id] = struct{}{}
	return nil
}
