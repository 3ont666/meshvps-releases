package process

import (
	"fmt"
	"testing"
)

func TestWebViewOwnerIsolation(t *testing.T) {
	runtime := `C:\Program Files (x86)\Microsoft\EdgeWebView\Application\158.0.1.0\msedgewebview2.exe`
	whatsapp := `C:\Program Files\WindowsApps\5319275A.WhatsAppDesktop_2.2645.101.0_x64__cv1g1gvanyjgm\WhatsApp.Root.exe`
	teams := `C:\Apps\Teams\Teams.exe`
	base := map[uint32]ownerNode{
		1: {PID: 1, Created: 10, User: "user", Session: 1, Path: whatsapp},
		2: {PID: 2, Parent: 1, Created: 20, User: "user", Session: 1, Path: runtime},
		3: {PID: 3, Parent: 2, Created: 30, User: "user", Session: 1, Path: runtime},
		4: {PID: 4, Created: 10, User: "user", Session: 1, Path: teams},
		5: {PID: 5, Parent: 4, Created: 20, User: "user", Session: 1, Path: runtime},
	}
	lookup := func(pid uint32) (ownerNode, error) {
		n, ok := base[pid]
		if !ok {
			return n, fmt.Errorf("gone")
		}
		return n, nil
	}
	if got := resolveWebViewOwner(3, runtime, lookup); got != whatsapp {
		t.Fatalf("WhatsApp owner: %q", got)
	}
	if got := resolveWebViewOwner(5, runtime, lookup); got != teams {
		t.Fatalf("independent WebView host: %q", got)
	}
	for _, which := range []string{"reused-parent", "different-user", "different-session", "missing", "loop", "shell"} {
		t.Run(which, func(t *testing.T) {
			saved := base[1]
			parent := saved
			switch which {
			case "reused-parent":
				parent.Created = 100
			case "different-user":
				parent.User = "other"
			case "different-session":
				parent.Session = 2
			case "missing":
				delete(base, 1)
			case "loop":
				parent.Parent = 3
				parent.Path = runtime
			case "shell":
				parent.Path = `C:\Windows\explorer.exe`
			}
			if which != "missing" {
				base[1] = parent
			}
			defer func() { base[1] = saved }()
			if got := resolveWebViewOwner(3, runtime, lookup); got != "" {
				t.Fatalf("unsafe owner accepted: %q", got)
			}
		})
	}
	if got := resolveWebViewOwner(1, whatsapp, lookup); got != "" {
		t.Fatal("ordinary application process was reattributed")
	}
	if got := resolveWebViewOwner(3, `C:\Other\msedgewebview2.exe`, lookup); got != "" {
		t.Fatal("PID/image mismatch accepted")
	}
}

func TestMeshEmbeddedHelpers(t *testing.T) {
	for _, helper := range []string{"QtWebEngineProcess.exe", "CefSharp.BrowserSubprocess.exe", "steamwebhelper.exe"} {
		t.Run(helper, func(t *testing.T) {
			host := `C:\Apps\Example\Example.exe`
			if helper == "steamwebhelper.exe" {
				host = `D:\Steam\steam.exe`
			}
			path := `C:\Apps\Example\helpers\` + helper
			nodes := map[uint32]ownerNode{
				1: {PID: 1, Created: 10, User: "user", Session: 1, Path: host},
				2: {PID: 2, Parent: 1, Created: 20, User: "user", Session: 1, Path: path},
				3: {PID: 3, Parent: 2, Created: 30, User: "user", Session: 1, Path: path},
			}
			lookup := func(pid uint32) (ownerNode, error) {
				n, ok := nodes[pid]
				if !ok {
					return n, fmt.Errorf("gone")
				}
				return n, nil
			}
			if got := resolveWebViewOwner(3, path, lookup); got != host {
				t.Fatalf("owner: %q", got)
			}
			parent := nodes[1]
			parent.Path = `C:\Runtime\python.exe`
			nodes[1] = parent
			if got := resolveWebViewOwner(3, path, lookup); got != "" {
				t.Fatalf("shared runtime accepted: %q", got)
			}
			parent.Path = host
			parent.Session = 2
			nodes[1] = parent
			if got := resolveWebViewOwner(3, path, lookup); got != "" {
				t.Fatalf("different session accepted: %q", got)
			}
		})
	}
	game := `D:\Steam\steamapps\common\Game\Game.exe`
	if got := resolveWebViewOwner(1, game, func(uint32) (ownerNode, error) {
		t.Fatal("ordinary game ancestry must not be read")
		return ownerNode{}, nil
	}); got != "" {
		t.Fatal("a launched game inherited the Steam rule")
	}
}
