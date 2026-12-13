package route

import (
	"context"
	"net/netip"
	"slices"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var meshGlobalIPv6 = netip.MustParsePrefix("2000::/3")
var meshNonPublicIPv4 = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

// Keep the original destination for the application-facing socket. The
// connection manager already maps replies from resolved UDP destinations.
func (r *Router) applyWindowsIPv4Fallback(ctx context.Context, metadata *adapter.InboundContext, selectedRule adapter.Rule, chain []adapter.Outbound) {
	if len(chain) != 1 {
		return
	}
	var ipv6Unavailable func(netip.Addr) bool
	switch {
	case chain[0].Type() == C.TypeDirect:
		direct, ok := chain[0].(interface{ NativeIPv6Unavailable(netip.Addr) bool })
		if !ok {
			return
		}
		ipv6Unavailable = direct.NativeIPv6Unavailable
	case chain[0].Tag() == "vps" && r.meshVPNIPv4Only:
		ipv6Unavailable = func(netip.Addr) bool { return true }
	default:
		return
	}
	lookup := func(ctx context.Context, name string, strategy C.DomainStrategy) ([]netip.Addr, error) {
		return r.dns.Lookup(adapter.WithContext(ctx, metadata), name, adapter.DNSQueryOptions{Strategy: strategy})
	}
	preservesRoute := func(ctx context.Context, addr netip.Addr) bool {
		candidate := *metadata
		candidate.Destination.Addr = addr
		candidate.DestinationAddresses = nil
		rule, _, buffers, packets, err := r.matchRule(ctx, &candidate, nil, nil)
		buf.ReleaseMulti(buffers)
		N.ReleaseMultiPacketBuffer(packets)
		// In particular, do not dial an A record that matches an IP exception
		// with a different outbound, even if the host and process match.
		return err == nil && !candidate.RouteOriginalDestination.IsValid() &&
			candidate.Destination.Addr == addr && candidate.Destination.Port == metadata.Destination.Port &&
			rule == selectedRule
	}
	if addresses := windowsDirectIPv4(ctx, *metadata, ipv6Unavailable, lookup, preservesRoute); len(addresses) > 0 {
		metadata.DestinationAddresses = addresses
		r.logger.InfoContext(ctx, "IPv6 unavailable on ", chain[0].Tag(), ", using verified IPv4 on the same route for ", metadata.Domain)
	}
}

func windowsDirectIPv4(ctx context.Context, metadata adapter.InboundContext, noNativeRoute func(netip.Addr) bool,
	lookup func(context.Context, string, C.DomainStrategy) ([]netip.Addr, error),
	preservesRoute func(context.Context, netip.Addr) bool,
) []netip.Addr {
	addr := metadata.Destination.Addr
	if metadata.InboundType != C.TypeTun || metadata.FakeIP || metadata.RouteOriginalDestination.IsValid() ||
		len(metadata.DestinationAddresses) > 0 || !meshGlobalIPv6.Contains(addr) ||
		!M.IsDomainName(metadata.Domain) || (metadata.Protocol != C.ProtocolTLS &&
		metadata.Protocol != C.ProtocolHTTP && metadata.Protocol != C.ProtocolQUIC) || !noNativeRoute(addr) {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	// Verify the application connected to a current address of the inspected
	// host. A TLS name alone cannot authorize changing an IP destination.
	ipv6, err := lookup(ctx, metadata.Domain, C.DomainStrategyIPv6Only)
	if err != nil || !slices.Contains(ipv6, addr) {
		return nil
	}
	ipv4, err := lookup(ctx, metadata.Domain, C.DomainStrategyIPv4Only)
	if err != nil || ctx.Err() != nil {
		return nil
	}
	var result []netip.Addr
	for _, candidate := range ipv4 {
		candidate = candidate.Unmap()
		if !candidate.Is4() || !candidate.IsGlobalUnicast() || !N.IsPublicAddr(candidate) ||
			slices.ContainsFunc(meshNonPublicIPv4, func(prefix netip.Prefix) bool { return prefix.Contains(candidate) }) ||
			slices.Contains(result, candidate) || !preservesRoute(ctx, candidate) {
			continue
		}
		result = append(result, candidate)
		if len(result) == 8 {
			break
		}
	}
	return result
}
