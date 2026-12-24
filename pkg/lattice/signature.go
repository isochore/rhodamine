package lattice

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/binary"
	"sync"

	"filippo.io/edwards25519"
)

const (
	keyWidth  = 4
	baseWidth = 7
	// partBits is the number of bits in one of the 8 parts of a scalar.
	partBits = 32
	parts    = 256 / partBits
)

var baseMultiples = sync.OnceValue(func() *multiples {
	return newMultiples(edwards25519.NewGeneratorPoint(), baseWidth)
})

// verifyingKey is an Ed25519 public key that is not of small order.
type verifyingKey struct {
	encoded ed25519.PublicKey
	// negative has the multiples of the negative key. They need 5 KiB, so a key that is
	// not in use does not have them.
	negative func() *multiples
}

// newVerifyingKey reports false if b is not the encoding of a usable key.
func newVerifyingKey(b []byte) (verifyingKey, bool) {
	point, err := new(edwards25519.Point).SetBytes(b)
	if err != nil || smallOrder([32]byte(b)) {
		return verifyingKey{}, false
	}
	return verifyingKey{b, sync.OnceValue(func() *multiples {
		return newMultiples(point.Negate(point), keyWidth)
	})}, true
}

// verify has the same result as VerifyStrict.
func (k verifyingKey) verify(message, signature []byte) bool {
	if len(signature) != ed25519.SignatureSize || smallOrder([32]byte(signature[:32])) {
		return false
	}
	commitment := signature[:32]
	s, err := new(edwards25519.Scalar).SetCanonicalBytes(signature[32:])
	if err != nil {
		return false
	}
	h := sha512.New()
	for _, part := range [][]byte{commitment, k.encoded, message} {
		_, _ = h.Write(part) // a hash never returns an error
	}
	challenge, err := new(edwards25519.Scalar).SetUniformBytes(h.Sum(nil))
	if err != nil {
		return false
	}
	base, key := baseMultiples(), k.negative()
	ofBase, ofKey := digits(s, baseWidth), digits(challenge, keyWidth)
	sum := edwards25519.NewIdentityPoint()
	for bit := partBits - 1; bit >= 0; bit-- {
		sum.Double(sum)
		base.add(sum, &ofBase, bit)
		key.add(sum, &ofKey, bit)
	}
	return bytes.Equal(sum.Bytes(), commitment)
}

// multiples has, for each part of a scalar, the odd multiples below 2^(width-1) of the
// point and of the value of the lowest bit in that part. A product thus needs 32 and
// not 256 doublings.
type multiples [parts][]edwards25519.Point

func newMultiples(point *edwards25519.Point, width int) *multiples {
	var m multiples
	next := new(edwards25519.Point).Set(point)
	for part := range m {
		odd := make([]edwards25519.Point, 1<<(width-2))
		odd[0].Set(next)
		next.Double(next)
		for i := range odd[1:] {
			odd[i+1].Add(&odd[i], next)
		}
		for range partBits - 1 {
			next.Double(next)
		}
		m[part] = odd
	}
	return &m
}

// add adds the multiples for one bit of each part to sum. The time depends on the
// digits, so they must not be secret.
func (m *multiples) add(sum *edwards25519.Point, digits *[256]int8, bit int) {
	for part, odd := range m {
		switch digit := int(digits[part*partBits+bit]); {
		case digit > 0:
			sum.Add(sum, &odd[digit/2])
		case digit < 0:
			sum.Subtract(sum, &odd[-digit/2])
		}
	}
}

// digits returns the non-adjacent form of a scalar: each digit is 0, or odd and below
// 2^(width-1), and from width digits, one at most is not 0.
func digits(scalar *edwards25519.Scalar, width int) (out [256]int8) {
	b := append(scalar.Bytes(), 0)
	carry := 0
	for bit := 0; bit < len(out); {
		window := int(binary.LittleEndian.Uint16(b[bit/8:])) >> (bit % 8)
		digit := window&(1<<width-1) + carry
		if digit%2 == 0 {
			bit++
			continue
		}
		carry = digit >> (width - 1)
		out[bit] = int8(digit - carry<<width)
		bit += width
	}
	return out
}
