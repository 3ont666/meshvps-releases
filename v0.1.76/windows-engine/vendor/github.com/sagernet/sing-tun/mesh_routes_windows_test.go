package tun

import (
	"net/netip"
	"testing"
)

func TestMeshNativeRoutePrefixAndMetric(t *testing.T) {
	routes := []meshRoute{
		{netip.MustParsePrefix("0.0.0.0/0"), 10, 4, false},
		{netip.MustParsePrefix("0.0.0.0/0"), 11, 35, false},
		{netip.MustParsePrefix("10.8.0.0/16"), 11, 200, false},
		{netip.MustParsePrefix("10.8.0.0/16"), 12, 100, false},
		{netip.MustParsePrefix("10.8.0.9/32"), 13, 1000, true},
		{netip.MustParsePrefix("2001:db8::/32"), 14, 50, false},
	}
	for _, tc := range []struct {
		address string
		index   int
		unsafe  bool
	}{
		{"192.0.2.22", 10, false},
		{"10.8.0.10", 12, false},
		{"10.8.0.9", 13, true}, // refuse rather than use a less-specific route
		{"2001:db8::1", 14, false},
	} {
		route, ok := bestMeshRoute(netip.MustParseAddr(tc.address), routes)
		if !ok || route.index != tc.index || route.unsafe != tc.unsafe {
			t.Fatalf("%s: got route %+v, found %v", tc.address, route, ok)
		}
	}
	if _, ok := bestMeshRoute(netip.MustParseAddr("2001:db9::1"), routes); ok {
		t.Fatal("IPv6 with no usable route must not fall back to IPv4")
	}
}
