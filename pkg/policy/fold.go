package policy

import (
	"cmp"
	"maps"
	"math/big"
	"math/bits"
	"net/netip"
	"slices"
	"strings"
)

// ipv4Root is 0.0.0.0/0 in the IPv4-mapped form that all keys use.
var ipv4Root = mapped(netip.PrefixFrom(netip.IPv4Unspecified(), 0))

var ipv6Root = netip.PrefixFrom(netip.IPv6Unspecified(), 0)

// mapped changes a prefix to its 128-bit form.
func mapped(p netip.Prefix) netip.Prefix {
	bits := p.Bits()
	if p.Addr().Is4() {
		bits += 96
	}
	return netip.PrefixFrom(netip.AddrFrom16(p.Addr().As16()), bits).Masked()
}

func hostPrefix(addr netip.Addr) netip.Prefix {
	return netip.PrefixFrom(addr, addr.BitLen())
}

// mark has the items that select one prefix. excludeCIDRs applies only to cidrBlocks,
// so the addresses from Services and URLs are separate.
type mark struct{ blocks, excluded, addresses []int }

// marks has the marks of one port space.
type marks map[netip.Prefix]*mark

func (m marks) at(p netip.Prefix) *mark {
	if m[p] == nil {
		m[p] = &mark{}
	}
	return m[p]
}

// layer has the items of a prefix and of all wider prefixes, as bits.
type layer struct {
	prefix                      netip.Prefix
	blocks, excluded, addresses big.Int
	set                         big.Int
}

// fill replaces the content of l. It uses the memory of l again, because each number
// has one bit for each item of the namespace.
func (l *layer) fill(p netip.Prefix, wider *layer, own *mark) {
	l.prefix = p
	setBits(l.blocks.Set(&wider.blocks), own.blocks)
	setBits(l.excluded.Set(&wider.excluded), own.excluded)
	setBits(l.addresses.Set(&wider.addresses), own.addresses)
	l.set.AndNot(&l.blocks, &l.excluded)
	l.set.Or(&l.set, &l.addresses)
}

func setBits(set *big.Int, items []int) {
	for _, item := range items {
		set.SetBit(set, item, 1)
	}
}

func elements(set *big.Int) []int {
	var items []int
	for i, word := range set.Bits() {
		for ; word != 0; word &= word - 1 {
			items = append(items, i*bits.UintSize+bits.TrailingZeros(uint(word)))
		}
	}
	return items
}

// fold calls emit for each prefix. set is complete for a longest-prefix match: it has
// each item that includes an address in the prefix, and for which no narrower prefix
// exists. effective changes the items that cover a prefix to this set. If redundant is
// true, the next wider prefix has the same set. emit must not keep set.
//
// Each include and each exclude is a prefix of the result or has the same set as
// its parent. Thus the longest match for an address has the same covering prefixes
// as the address.
func fold(m marks, effective func(items *big.Int), emit func(p netip.Prefix, set *big.Int, redundant bool) error) error {
	// ::/0 contains the IPv4-mapped block, but an IPv6 rule must not match IPv4.
	m.at(ipv4Root)
	prefixes := slices.SortedFunc(maps.Keys(m), func(a, b netip.Prefix) int {
		return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
	})
	stack := []*layer{{prefix: ipv6Root}}
	depth := 1
	for _, p := range prefixes {
		for !stack[depth-1].prefix.Contains(p.Addr()) {
			depth--
		}
		parent := stack[depth-1]
		wider := parent
		if p == ipv4Root {
			wider = stack[0]
		}
		if depth == len(stack) {
			stack = append(stack, &layer{})
		}
		l := stack[depth]
		depth++
		l.fill(p, wider, m[p])
		effective(&l.set)
		if err := emit(p, &l.set, l.set.Cmp(&parent.set) == 0); err != nil {
			return err
		}
	}
	return nil
}

func reversed(s string) string {
	b := []byte(s)
	slices.Reverse(b)
	return string(b)
}

// foldNames calls emit for each pattern with its items and those of all wider patterns.
// emit must not keep the items.
func foldNames(patterns map[string][]int, emit func(pattern string, items *big.Int) error) error {
	type layer struct {
		suffix string
		items  *big.Int
	}
	// In this order, a wildcard comes directly before all names with its suffix.
	order := make(map[string]string, len(patterns))
	for pattern := range patterns {
		suffix, wildcard := strings.CutPrefix(pattern, "*")
		key := reversed(suffix)
		if !wildcard {
			key += "\x00"
		}
		order[key] = pattern
	}
	stack := []layer{{"", new(big.Int)}}
	for _, key := range slices.Sorted(maps.Keys(order)) {
		pattern := order[key]
		for !strings.HasSuffix(pattern, stack[len(stack)-1].suffix) {
			stack = stack[:len(stack)-1]
		}
		items := new(big.Int).Set(stack[len(stack)-1].items)
		setBits(items, patterns[pattern])
		if err := emit(pattern, items); err != nil {
			return err
		}
		if suffix, wildcard := strings.CutPrefix(pattern, "*"); wildcard {
			stack = append(stack, layer{suffix, items})
		}
	}
	return nil
}
