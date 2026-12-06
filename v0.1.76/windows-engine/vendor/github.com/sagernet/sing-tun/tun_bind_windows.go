package tun

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-tun/internal/winipcfg"
	"golang.org/x/sys/windows"
)

var ErrNoMeshNativeRoute = errors.New("no safe native Windows route")

type meshRoute struct {
	prefix netip.Prefix
	index  int
	metric uint64
	unsafe bool
}

// MeshNativeRoutes holds a short-lived view of Windows routing without MeshVPS's
// own adapters. Each new Direct socket is bound to the winning interface.
type MeshNativeRoutes struct {
	Excluded []string
	mu       sync.Mutex
	cache    [2]struct {
		until  time.Time
		routes []meshRoute
	}
}

func (m *MeshNativeRoutes) Interface(destination netip.Addr) (int, error) {
	family, slot := winipcfg.AddressFamily(windows.AF_INET), 0
	if destination.Is6() {
		family, slot = windows.AF_INET6, 1
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	entry := &m.cache[slot]
	if !time.Now().Before(entry.until) {
		routes, err := m.read(family)
		if err != nil {
			return 0, err
		}
		entry.routes = routes
		entry.until = time.Now().Add(250 * time.Millisecond)
	}
	route, found := bestMeshRoute(destination, entry.routes)
	if !found {
		return 0, fmt.Errorf("%w to %v (interface unavailable)", ErrNoMeshNativeRoute, destination)
	}
	if route.unsafe {
		return 0, fmt.Errorf("no safe native Windows route to %v (forwarding or weak host send)", destination)
	}
	return route.index, nil
}

func bestMeshRoute(destination netip.Addr, routes []meshRoute) (meshRoute, bool) {
	destination = destination.WithZone("")
	var best meshRoute
	found := false
	for _, route := range routes {
		if !route.prefix.Contains(destination) {
			continue
		}
		if !found || route.prefix.Bits() > best.prefix.Bits() ||
			route.prefix.Bits() == best.prefix.Bits() && route.metric < best.metric {
			best, found = route, true
		}
	}
	return best, found
}

func (m *MeshNativeRoutes) read(family winipcfg.AddressFamily) ([]meshRoute, error) {
	rows, err := winipcfg.GetIPForwardTable2(family)
	if err != nil {
		return nil, err
	}
	type interfaceState struct {
		usable bool
		metric uint32
		unsafe bool
	}
	interfaces := make(map[winipcfg.LUID]interfaceState)
	var routes []meshRoute
	for _, route := range rows {
		if route.Loopback || route.ValidLifetime == 0 {
			continue
		}
		state, cached := interfaces[route.InterfaceLUID]
		if !cached {
			state = m.interfaceState(route.InterfaceLUID, family)
			interfaces[route.InterfaceLUID] = state
		}
		if state.usable {
			routes = append(routes, meshRoute{route.DestinationPrefix.Prefix(), int(route.InterfaceIndex), uint64(route.Metric) + uint64(state.metric), state.unsafe})
		}
	}
	return routes, nil
}

func (m *MeshNativeRoutes) interfaceState(luid winipcfg.LUID, family winipcfg.AddressFamily) (state struct {
	usable bool
	metric uint32
	unsafe bool
}) {
	row, err := luid.Interface()
	if err != nil || row.OperStatus != winipcfg.IfOperStatusUp || row.Type == winipcfg.IfTypeSoftwareLoopback {
		return
	}
	for _, alias := range m.Excluded {
		if strings.EqualFold(row.Alias(), alias) {
			return
		}
	}
	ip, err := luid.IPInterface(family)
	if err != nil || !ip.Connected {
		return
	}
	state.usable = true
	state.metric = ip.Metric
	state.unsafe = ip.WeakHostSend || ip.ForwardingEnabled
	return
}
