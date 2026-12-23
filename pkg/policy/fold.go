package policy

import (
	"cmp"
	"math/big"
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
	return netip.PrefixFrom(netip.AddrFrom16(addr.As16()), 128)
}

// mark has the selectors that include or exclude one prefix.
type mark struct{ include, exclude big.Int }

// marks has the marks of one port space.
type marks map[netip.Prefix]*mark

func (m marks) at(p netip.Prefix) *mark {
	if m[p] == nil {
		m[p] = &mark{}
	}
	return m[p]
}

// folded is a prefix and the set of selectors that cover it.
type folded struct {
	prefix netip.Prefix
	set    *big.Int
}

// fold returns the prefixes for a longest-prefix match. The set of each prefix is
// complete: it has each selector that includes an address in the prefix, and for
// which no narrower prefix in the result exists. effective changes the selectors
// that cover a prefix to the set for the result. ipv4 is the set of 0.0.0.0/0.
//
// Each include and each exclude is a prefix of the result or has the same set as
// its parent. Thus the longest match for an address has the same covering prefixes
// as the address.
func fold(m marks, effective func(covering *big.Int) *big.Int) (out []folded, ipv4 *big.Int) {
	// ::/0 contains the IPv4-mapped block, but an IPv6 rule must not match IPv4.
	m.at(ipv4Root)
	prefixes := make([]netip.Prefix, 0, len(m))
	for p := range m {
		prefixes = append(prefixes, p)
	}
	slices.SortFunc(prefixes, func(a, b netip.Prefix) int {
		return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
	})

	type frame struct {
		mark
		prefix netip.Prefix
		set    *big.Int
	}
	root := &frame{prefix: ipv6Root, set: new(big.Int)}
	stack := []*frame{root}
	for _, p := range prefixes {
		for !stack[len(stack)-1].prefix.Contains(p.Addr()) {
			stack = stack[:len(stack)-1]
		}
		parent := stack[len(stack)-1]
		inherited := parent
		if p == ipv4Root {
			inherited = root
		}
		f := &frame{prefix: p}
		f.include.Or(&inherited.include, &m[p].include)
		f.exclude.Or(&inherited.exclude, &m[p].exclude)
		f.set = effective(new(big.Int).AndNot(&f.include, &f.exclude))
		if p == ipv4Root {
			ipv4 = f.set
		}
		if f.set.Cmp(parent.set) != 0 {
			out = append(out, folded{p, f.set})
		}
		stack = append(stack, f)
	}
	return out, ipv4
}

// foldNames adds to each pattern the sets of all wider patterns.
func foldNames(patterns map[string]*big.Int) map[string]*big.Int {
	out := make(map[string]*big.Int, len(patterns))
	for pattern, own := range patterns {
		set := new(big.Int).Set(own)
		for _, rest, ok := strings.Cut(strings.TrimPrefix(pattern, "*."), "."); ok; _, rest, ok = strings.Cut(rest, ".") {
			if wider := patterns["*."+rest]; wider != nil {
				set.Or(set, wider)
			}
		}
		out[pattern] = set
	}
	return out
}
