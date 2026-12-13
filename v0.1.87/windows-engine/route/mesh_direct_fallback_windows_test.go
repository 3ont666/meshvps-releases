package route

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	M "github.com/sagernet/sing/common/metadata"
)

func TestWindowsDirectIPv4KeepsRoutingPolicy(t *testing.T) {
	original := netip.MustParseAddr("2001:4860:4860::8888")
	allowed := netip.MustParseAddr("8.8.8.8")
	viaVPN := netip.MustParseAddr("1.1.1.1")
	internal := netip.MustParseAddr("192.168.10.1")
	shared := netip.MustParseAddr("100.64.10.1")
	for _, protocol := range []string{C.ProtocolTLS, C.ProtocolQUIC, C.ProtocolHTTP} {
		t.Run(protocol, func(t *testing.T) {
			metadata := adapter.InboundContext{InboundType: C.TypeTun, Protocol: protocol,
				Domain: "test.example.org", Destination: M.SocksaddrFrom(original, 443)}
			var visited []C.DomainStrategy
			lookup := func(_ context.Context, host string, strategy C.DomainStrategy) ([]netip.Addr, error) {
				if host != metadata.Domain {
					t.Fatal("looked up a different hostname")
				}
				visited = append(visited, strategy)
				if strategy == C.DomainStrategyIPv6Only {
					return []netip.Addr{original}, nil
				}
				return []netip.Addr{viaVPN, internal, shared, allowed, allowed, original}, nil
			}
			addresses := windowsDirectIPv4(context.Background(), metadata,
				func(addr netip.Addr) bool { return addr == original }, lookup,
				func(_ context.Context, candidate netip.Addr) bool {
					if candidate == internal || candidate == shared {
						t.Errorf("private candidate was considered: %v", candidate)
					}
					return candidate != viaVPN
				})
			if !slices.Equal(addresses, []netip.Addr{allowed}) {
				t.Fatalf("got %v, want only the allowed direct address %v", addresses, allowed)
			}
			if !slices.Equal(visited, []C.DomainStrategy{C.DomainStrategyIPv6Only, C.DomainStrategyIPv4Only}) {
				t.Fatalf("unexpected DNS queries: %v", visited)
			}
			if metadata.Destination.Addr != original {
				t.Fatal("the application-facing destination changed")
			}
		})
	}
}

func TestWindowsDirectIPv4LeavesOtherFlowsAlone(t *testing.T) {
	original := netip.MustParseAddr("2001:4860:4860::8888")
	ipv4 := netip.MustParseAddr("8.8.8.8")
	for _, fixture := range []struct {
		name        string
		configure   func(*adapter.InboundContext)
		native      bool
		proven      bool
		dnsError    bool
		sameRoute   bool
		wantLookups int
	}{
		{name: "native IPv6 works", native: true},
		{name: "literal IPv6", configure: func(m *adapter.InboundContext) { m.Domain = "" }},
		{name: "malformed domain", configure: func(m *adapter.InboundContext) { m.Domain = "bad host" }},
		{name: "non-TUN inbound", configure: func(m *adapter.InboundContext) { m.InboundType = C.TypeMixed }},
		{name: "SSH", configure: func(m *adapter.InboundContext) { m.Protocol = C.ProtocolSSH }},
		{name: "already resolved", configure: func(m *adapter.InboundContext) { m.DestinationAddresses = []netip.Addr{ipv4} }},
		{name: "explicit override", configure: func(m *adapter.InboundContext) { m.RouteOriginalDestination = m.Destination }},
		{name: "synthetic address", configure: func(m *adapter.InboundContext) { m.FakeIP = true }},
		{name: "unverified TLS name", wantLookups: 1},
		{name: "DNS unavailable", dnsError: true, wantLookups: 1},
		{name: "all IPv4 candidates use another route", proven: true, wantLookups: 2},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			metadata := adapter.InboundContext{InboundType: C.TypeTun, Protocol: C.ProtocolTLS,
				Domain: "test.example.org", Destination: M.SocksaddrFrom(original, 443)}
			if fixture.configure != nil {
				fixture.configure(&metadata)
			}
			calls := 0
			addresses := windowsDirectIPv4(context.Background(), metadata, func(netip.Addr) bool { return !fixture.native },
				func(_ context.Context, _ string, strategy C.DomainStrategy) ([]netip.Addr, error) {
					calls++
					if fixture.dnsError {
						return nil, errors.New("fixture DNS failure")
					}
					if strategy == C.DomainStrategyIPv6Only {
						if fixture.proven {
							return []netip.Addr{original}, nil
						}
						return []netip.Addr{netip.MustParseAddr("2606:4700:4700::1111")}, nil
					}
					return []netip.Addr{ipv4}, nil
				}, func(context.Context, netip.Addr) bool { return fixture.sameRoute })
			if len(addresses) != 0 || calls != fixture.wantLookups {
				t.Fatalf("unexpected candidates %v or DNS lookups %d", addresses, calls)
			}
		})
	}
}
