package process

import (
	"net"
	"net/netip"
	"os"
	"testing"
)

func TestMeshSocketOwnerRanks(t *testing.T) {
	local := netip.MustParseAddrPort("192.0.2.1:1234")
	remote := netip.MustParseAddrPort("192.0.2.2:443")
	var tcp socketOwner
	tcp.tcp(10, 5, local, netip.MustParseAddrPort("192.0.2.3:443"), local, remote)
	tcp.tcp(20, 11, local, remote, local, remote)
	tcp.tcp(30, 5, local, remote, local, remote)
	if pid, err := tcp.result(); err != nil || pid != 30 {
		t.Fatalf("TCP owner = %d, %v", pid, err)
	}
	var udp socketOwner
	wildcard := netip.MustParseAddrPort("0.0.0.0:1234")
	udp.udp(10, wildcard, local)
	udp.udp(11, wildcard, local)
	udp.udp(20, local, local)
	udp.udp(12, wildcard, local)
	if pid, err := udp.result(); err != nil || pid != 20 {
		t.Fatalf("UDP owner = %d, %v", pid, err)
	}
	udp.udp(21, local, local)
	if _, err := udp.result(); err != ErrNotFound {
		t.Fatal("ambiguous UDP rows were attributed to a process")
	}
}

func TestMeshSocketOwnerWindowsTable(t *testing.T) {
	for _, protocol := range []string{"tcp4", "tcp6"} {
		t.Run(protocol, func(t *testing.T) {
			host := "127.0.0.1:0"
			if protocol == "tcp6" {
				host = "[::1]:0"
			}
			listener, err := net.Listen(protocol, host)
			if err != nil && protocol == "tcp6" {
				t.Skipf("IPv6 loopback unavailable: %v", err)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			client, err := net.Dial(protocol, listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			server, err := listener.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			local := client.LocalAddr().(*net.TCPAddr).AddrPort()
			remote := client.RemoteAddr().(*net.TCPAddr).AddrPort()
			pid, err := findSocketOwner("tcp", local, remote)
			if err != nil || pid != uint32(os.Getpid()) {
				t.Fatalf("Win32 table owner = %d, %v, want %d", pid, err, os.Getpid())
			}
		})
	}
}
