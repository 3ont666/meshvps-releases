package process

import (
	"net/netip"

	"github.com/sagernet/sing/common/winiphlpapi"
)

type socketOwner struct {
	pid       uint32
	rank      uint8
	ambiguous bool
}

func (o *socketOwner) add(pid uint32, rank uint8) {
	if rank > o.rank {
		*o = socketOwner{pid: pid, rank: rank}
	} else if rank == o.rank && pid != o.pid {
		o.ambiguous = true
	}
}

func (o *socketOwner) tcp(pid uint32, state uint32, local, remote, source, destination netip.AddrPort) {
	// MIB_TCP_STATE_CLOSED, LISTEN, TIME_WAIT and DELETE_TCB cannot own a new outgoing stream.
	if state <= 2 || state >= 11 || local != source || destination.IsValid() && remote != destination {
		return
	}
	o.add(pid, 1)
}

func (o *socketOwner) udp(pid uint32, local, source netip.AddrPort) {
	if local == source {
		o.add(pid, 2)
	} else if local.Port() == source.Port() && local.Addr().IsUnspecified() {
		o.add(pid, 1)
	}
}

func (o socketOwner) result() (uint32, error) {
	if o.rank == 0 || o.ambiguous {
		return 0, ErrNotFound
	}
	return o.pid, nil
}

func findSocketOwner(network string, source, destination netip.AddrPort) (uint32, error) {
	source = netip.AddrPortFrom(source.Addr().Unmap().WithZone(""), source.Port())
	destination = netip.AddrPortFrom(destination.Addr().Unmap().WithZone(""), destination.Port())
	var owner socketOwner
	switch network {
	case "tcp":
		if source.Addr().Is4() {
			rows, err := winiphlpapi.GetExtendedTcpTable()
			if err != nil {
				return 0, err
			}
			for _, row := range rows {
				local := netip.AddrPortFrom(winiphlpapi.DwordToAddr(row.DwLocalAddr), winiphlpapi.DwordToPort(row.DwLocalPort))
				remote := netip.AddrPortFrom(winiphlpapi.DwordToAddr(row.DwRemoteAddr), winiphlpapi.DwordToPort(row.DwRemotePort))
				owner.tcp(row.DwOwningPid, row.DwState, local, remote, source, destination)
			}
		} else {
			rows, err := winiphlpapi.GetExtendedTcp6Table()
			if err != nil {
				return 0, err
			}
			for _, row := range rows {
				local := netip.AddrPortFrom(netip.AddrFrom16(row.UcLocalAddr), winiphlpapi.DwordToPort(row.DwLocalPort))
				remote := netip.AddrPortFrom(netip.AddrFrom16(row.UcRemoteAddr), winiphlpapi.DwordToPort(row.DwRemotePort))
				owner.tcp(row.DwOwningPid, row.DwState, local, remote, source, destination)
			}
		}
	case "udp":
		if source.Addr().Is4() {
			rows, err := winiphlpapi.GetExtendedUdpTable()
			if err != nil {
				return 0, err
			}
			for _, row := range rows {
				owner.udp(row.DwOwningPid, netip.AddrPortFrom(winiphlpapi.DwordToAddr(row.DwLocalAddr), winiphlpapi.DwordToPort(row.DwLocalPort)), source)
			}
		} else {
			rows, err := winiphlpapi.GetExtendedUdp6Table()
			if err != nil {
				return 0, err
			}
			for _, row := range rows {
				owner.udp(row.DwOwningPid, netip.AddrPortFrom(netip.AddrFrom16(row.UcLocalAddr), winiphlpapi.DwordToPort(row.DwLocalPort)), source)
			}
		}
	}
	return owner.result()
}
