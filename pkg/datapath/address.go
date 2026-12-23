//go:build linux

package datapath

import (
	"encoding/binary"
	"math/bits"
	"net/netip"
)

// newAddr returns the 16-byte form of a. IPv4 uses the mapped form.
func newAddr(a netip.Addr) coreAddr {
	b := a.As16()
	var out coreAddr
	for i := range out.W {
		out.W[i] = binary.NativeEndian.Uint32(b[4*i:])
	}
	return out
}

func (a coreAddr) netip() netip.Addr {
	var b [16]byte
	for i, w := range a.W {
		binary.NativeEndian.PutUint32(b[4*i:], w)
	}
	return netip.AddrFrom16(b).Unmap()
}

// swapPort converts a port between host byte order and network byte order. The
// generated files permit only little-endian hosts.
func swapPort(port uint16) uint16 { return bits.ReverseBytes16(port) }
