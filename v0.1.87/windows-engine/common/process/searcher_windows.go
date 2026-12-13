package process

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/winiphlpapi"

	"golang.org/x/sys/windows"
)

var _ Searcher = (*windowsSearcher)(nil)

type windowsSearcher struct{}

func NewSearcher(_ Config) (Searcher, error) {
	err := initWin32API()
	if err != nil {
		return nil, E.Cause(err, "init win32 api")
	}
	return &windowsSearcher{}, nil
}

func initWin32API() error {
	return winiphlpapi.LoadExtendedTable()
}

func (s *windowsSearcher) ResetCache() {
}

func (s *windowsSearcher) Close() error {
	return nil
}

func (s *windowsSearcher) FindProcessInfo(ctx context.Context, network string, source netip.AddrPort, destination netip.AddrPort) (*adapter.ConnectionOwner, error) {
	network = N.NetworkName(network)
	pid, err := findSocketOwner(network, source, destination)
	if errors.Is(err, ErrNotFound) {
		timer := time.NewTimer(15 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timer.C:
			pid, err = findSocketOwner(network, source, destination)
		}
	}
	if err != nil {
		return nil, err
	}
	path, err := getProcessPath(pid)
	if err != nil {
		return &adapter.ConnectionOwner{ProcessID: pid, UserId: -1}, err
	}
	return &adapter.ConnectionOwner{ProcessID: pid, ProcessPath: path, OwnerProcessPath: resolveWebViewOwner(pid, path, readOwnerNode), UserId: -1}, nil
}

func getProcessPath(pid uint32) (string, error) {
	switch pid {
	case 0:
		return ":System Idle Process", nil
	case 4:
		return ":System", nil
	}
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(handle)
	size := uint32(syscall.MAX_LONG_PATH)
	buf := make([]uint16, syscall.MAX_LONG_PATH)
	err = windows.QueryFullProcessImageName(handle, 0, &buf[0], &size)
	if err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf[:size]), nil
}

// Embedded browser helpers carry traffic for their owning applications.
// Associate only a live, verified ancestry chain; never match the runtime globally.
type ownerNode struct {
	PID, Parent, Session uint32
	Created              uint64
	User, Path           string
}

func resolveWebViewOwner(pid uint32, path string, lookup func(uint32) (ownerNode, error)) string {
	helper := strings.ToLower(filepath.Base(path))
	if !isNetworkHelper(helper) {
		return ""
	}
	child, err := lookup(pid)
	if err != nil || child.PID != pid || !strings.EqualFold(child.Path, path) || child.Created == 0 || child.User == "" {
		return ""
	}
	user, session := child.User, child.Session
	seen := map[uint32]bool{pid: true}
	for depth := 0; depth < 8; depth++ {
		if child.Parent == 0 || seen[child.Parent] {
			return ""
		}
		seen[child.Parent] = true
		parent, err := lookup(child.Parent)
		if err != nil || parent.PID != child.Parent || parent.Created == 0 || parent.Created > child.Created || parent.User != user || parent.Session != session {
			return ""
		}
		name := strings.ToLower(filepath.Base(parent.Path))
		if name != helper {
			// Steam's helper must belong to Steam, never an arbitrary launcher.
			if helper == "steamwebhelper.exe" && name != "steam.exe" {
				return ""
			}
			switch name {
			case "", ".", "explorer.exe", "runtimebroker.exe", "applicationframehost.exe", "svchost.exe", "cmd.exe", "powershell.exe", "pwsh.exe", "rundll32.exe", "python.exe", "pythonw.exe", "dotnet.exe", "java.exe", "javaw.exe", "wscript.exe", "cscript.exe", "conhost.exe", "services.exe", "taskhostw.exe":
				return ""
			}
			if !filepath.IsAbs(parent.Path) || !strings.EqualFold(filepath.Ext(parent.Path), ".exe") {
				return ""
			}
			return parent.Path
		}
		child = parent
	}
	return ""
}

func isNetworkHelper(name string) bool {
	switch name {
	case "msedgewebview2.exe", "qtwebengineprocess.exe", "cefsharp.browsersubprocess.exe", "steamwebhelper.exe":
		return true
	}
	return false
}

func readOwnerNode(pid uint32) (ownerNode, error) {
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ownerNode{}, err
	}
	defer windows.CloseHandle(handle)
	var basic windows.PROCESS_BASIC_INFORMATION
	if err = windows.NtQueryInformationProcess(handle, windows.ProcessBasicInformation, unsafe.Pointer(&basic), uint32(unsafe.Sizeof(basic)), nil); err != nil {
		return ownerNode{}, err
	}
	var created, exited, kernel, userTime windows.Filetime
	if err = windows.GetProcessTimes(handle, &created, &exited, &kernel, &userTime); err != nil {
		return ownerNode{}, err
	}
	if exited.HighDateTime != 0 || exited.LowDateTime != 0 {
		return ownerNode{}, ErrNotFound
	}
	var session uint32
	if err = windows.ProcessIdToSessionId(pid, &session); err != nil {
		return ownerNode{}, err
	}
	var token windows.Token
	if err = windows.OpenProcessToken(handle, windows.TOKEN_QUERY, &token); err != nil {
		return ownerNode{}, err
	}
	defer token.Close()
	tokenUser, err := token.GetTokenUser()
	if err != nil {
		return ownerNode{}, err
	}
	var size uint32 = 32768
	name := make([]uint16, size)
	if err = windows.QueryFullProcessImageName(handle, 0, &name[0], &size); err != nil {
		return ownerNode{}, err
	}
	return ownerNode{PID: pid, Parent: uint32(basic.InheritedFromUniqueProcessId), Session: session,
		Created: uint64(created.HighDateTime)<<32 | uint64(created.LowDateTime), User: tokenUser.User.Sid.String(), Path: windows.UTF16ToString(name[:size])}, nil
}
