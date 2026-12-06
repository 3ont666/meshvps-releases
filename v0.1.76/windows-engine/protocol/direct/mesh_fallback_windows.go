package direct

import (
	"net/netip"

	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing/common"
)

func (h *Outbound) NativeIPv6Unavailable(destination netip.Addr) bool {
	native, ok := common.Cast[*dialer.DefaultDialer](h.dialer)
	return ok && native.NativeIPv6Unavailable(destination)
}
