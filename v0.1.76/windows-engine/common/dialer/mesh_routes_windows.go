package dialer

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"syscall"

	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
)

func (d *DefaultDialer) NativeIPv6Unavailable(destination netip.Addr) bool {
	if d.nativeRoutes == nil || !destination.Is6() || destination.Is4In6() {
		return false
	}
	_, err := d.nativeRoutes.Interface(destination)
	return errors.Is(err, tun.ErrNoMeshNativeRoute)
}

func meshNativeRouteControl(routes *tun.MeshNativeRoutes, finder control.InterfaceFinder) control.Func {
	return func(network, address string, conn syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			host = address
		}
		destination, err := netip.ParseAddr(host)
		if err != nil || destination.IsUnspecified() {
			return fmt.Errorf("native Windows route needs a concrete destination: %q", address)
		}
		destination = destination.Unmap()
		if destination.IsLoopback() {
			return nil
		}
		index, err := routes.Interface(destination)
		if err != nil {
			return err
		}
		if destination.Zone() != "" {
			scope := destination.Zone()
			if number, err := strconv.Atoi(scope); err == nil && number != index {
				return fmt.Errorf("native Windows route does not match IPv6 scope %s", scope)
			}
		}
		network, _, _ = strings.Cut(network, ":")
		return control.BindToInterface0(finder, conn, network, address, "", index, false)
	}
}
