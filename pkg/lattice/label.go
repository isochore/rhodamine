// Package lattice has the label algebra of docs/concepts/lattice.md, the
// declassification clamp, and the signed envelope. crates/lattice is the same
// code in Rust, and test/vectors keeps the two equal.
package lattice

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
)

// Flags of a label that components set and read.
const (
	FlagDeclassified uint16 = 1 << 1
	FlagClamped      uint16 = 1 << 2

	flagReserved uint16 = 1 << 0
	epochShift          = 8
)

// Label is an element of the lattice, with the metadata of its emission.
type Label struct {
	Secrecy, Integrity uint8
	Flags              uint16
	Lineage            uint32
	Compartments       uint64
}

// Bottom is the label of a subject that received no data.
var Bottom = Label{Integrity: math.MaxUint8}

// Join returns the least upper bound of l and o.
func (l Label) Join(o Label) Label {
	return Label{
		Secrecy:      max(l.Secrecy, o.Secrecy),
		Integrity:    min(l.Integrity, o.Integrity),
		Flags:        (l.Flags | o.Flags) & FlagClamped,
		Lineage:      l.Lineage | o.Lineage,
		Compartments: l.Compartments | o.Compartments,
	}
}

// Satisfies reports whether a sink with guard g accepts l.
func (l Label) Satisfies(g Guard) bool {
	return !g.Closed && l.Secrecy <= g.MaxSecrecy && l.Integrity >= g.MinIntegrity && l.Compartments&^g.AllowedCompartments == 0
}

// WithEpoch returns l with the epoch of the dictionary that names its compartments.
func (l Label) WithEpoch(epoch uint32) Label {
	l.Flags = l.Flags&(1<<epochShift-1) | uint16(epoch)<<epochShift
	return l
}

// Bytes returns the wire form of l.
func (l Label) Bytes() [16]byte {
	var b [16]byte
	b[0], b[1] = l.Secrecy, l.Integrity
	binary.BigEndian.PutUint16(b[2:], l.Flags&^flagReserved)
	binary.BigEndian.PutUint32(b[4:], l.Lineage)
	binary.BigEndian.PutUint64(b[8:], l.Compartments)
	return b
}

// LabelFromBytes reads the wire form of a label.
func LabelFromBytes(b [16]byte) Label {
	return Label{
		Secrecy:      b[0],
		Integrity:    b[1],
		Flags:        binary.BigEndian.Uint16(b[2:]) &^ flagReserved,
		Lineage:      binary.BigEndian.Uint32(b[4:]),
		Compartments: binary.BigEndian.Uint64(b[8:]),
	}
}

// Proto returns the message form of l.
func (l Label) Proto() *pb.Label {
	return &pb.Label{
		Secrecy:      uint32(l.Secrecy),
		Integrity:    uint32(l.Integrity),
		Flags:        uint32(l.Flags),
		Lineage:      l.Lineage,
		Compartments: l.Compartments,
	}
}

// LabelFromProto reads the message form of a label. An absent label is Bottom.
func LabelFromProto(p *pb.Label) (Label, error) {
	if p == nil {
		return Bottom, nil
	}
	if p.Secrecy > math.MaxUint8 || p.Integrity > math.MaxUint8 || p.Flags > math.MaxUint16 {
		return Label{}, fmt.Errorf("label is out of range: secrecy %d, integrity %d, flags %#x", p.Secrecy, p.Integrity, p.Flags)
	}
	return Label{
		Secrecy:      uint8(p.Secrecy),
		Integrity:    uint8(p.Integrity),
		Flags:        uint16(p.Flags),
		Lineage:      p.Lineage,
		Compartments: p.Compartments,
	}, nil
}

// Lineage returns the two Bloom filter bits of a source.
func Lineage(source string) uint32 {
	d := sha256.Sum256([]byte(source))
	first := d[0] % 32
	second := (first + 1 + d[1]%31) % 32
	return 1<<first | 1<<second
}

// Guard is the upper bound of a sink.
type Guard struct {
	MaxSecrecy, MinIntegrity uint8
	AllowedCompartments      uint64
	Closed                   bool // accepts no label
}

// Unguarded accepts all labels.
var Unguarded = Guard{MaxSecrecy: math.MaxUint8, AllowedCompartments: math.MaxUint64}

// Meet returns the guard that accepts a label only if g and o accept it.
func (g Guard) Meet(o Guard) Guard {
	return Guard{
		MaxSecrecy:          min(g.MaxSecrecy, o.MaxSecrecy),
		MinIntegrity:        max(g.MinIntegrity, o.MinIntegrity),
		AllowedCompartments: g.AllowedCompartments & o.AllowedCompartments,
		Closed:              g.Closed || o.Closed,
	}
}

// Proto returns the message form of g.
func (g Guard) Proto() *pb.Guard {
	return &pb.Guard{
		MaxSecrecy:          uint32(g.MaxSecrecy),
		MinIntegrity:        uint32(g.MinIntegrity),
		AllowedCompartments: g.AllowedCompartments,
		Closed:              g.Closed,
	}
}

// GuardFromProto reads the message form of a guard. An absent guard is Unguarded.
func GuardFromProto(p *pb.Guard) (Guard, error) {
	if p == nil {
		return Unguarded, nil
	}
	if p.MaxSecrecy > math.MaxUint8 || p.MinIntegrity > math.MaxUint8 {
		return Guard{}, fmt.Errorf("guard is out of range: secrecy %d, integrity %d", p.MaxSecrecy, p.MinIntegrity)
	}
	return Guard{
		MaxSecrecy:          uint8(p.MaxSecrecy),
		MinIntegrity:        uint8(p.MinIntegrity),
		AllowedCompartments: p.AllowedCompartments,
		Closed:              p.Closed,
	}, nil
}

// Transform is a limit on declassification. A binding, a grant, and the request
// of a declassifier each have one, and their Meet is the effective transform.
type Transform struct {
	MinSecrecy, MaxIntegrity uint8
	Removable                uint64
}

// AnyTransform is the transform without limits.
var AnyTransform = Transform{MaxIntegrity: math.MaxUint8, Removable: math.MaxUint64}

// Meet returns the transform that t and o both permit.
func (t Transform) Meet(o Transform) Transform {
	return Transform{
		MinSecrecy:   max(t.MinSecrecy, o.MinSecrecy),
		MaxIntegrity: min(t.MaxIntegrity, o.MaxIntegrity),
		Removable:    t.Removable & o.Removable,
	}
}

// Declassify returns the label of the output of a declassifier that received in.
func Declassify(in Label, t Transform) Label {
	return Label{
		Secrecy:      min(in.Secrecy, t.MinSecrecy),
		Integrity:    max(in.Integrity, t.MaxIntegrity),
		Flags:        in.Flags&FlagClamped | FlagDeclassified,
		Lineage:      in.Lineage,
		Compartments: in.Compartments &^ t.Removable,
	}
}
