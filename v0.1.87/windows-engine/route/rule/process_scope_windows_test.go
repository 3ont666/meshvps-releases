package rule

import (
	"context"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"testing"
)

func TestMeshProcessScope(t *testing.T) {
	info := &adapter.InboundContext{ProcessInfo: &adapter.ConnectionOwner{ProcessPath: `C:\Runtime\helper.exe`, OwnerProcessPath: `C:\Apps\app.exe`}}
	for _, scope := range []string{"actual", "owner", "any", ""} {
		host, err := NewScopedProcessPathRegexItem([]string{`(?i)^C:\\Apps\\app\.exe$`}, scope)
		if err != nil {
			t.Fatal(err)
		}
		if host.Match(info) != (scope != "actual") {
			t.Fatalf("host scope %q", scope)
		}
		helper, err := NewScopedProcessPathRegexItem([]string{`(?i)^C:\\Runtime\\helper\.exe$`}, scope)
		if err != nil {
			t.Fatal(err)
		}
		if helper.Match(info) != (scope != "owner") {
			t.Fatalf("helper scope %q", scope)
		}
		if helper.Match(&adapter.InboundContext{}) {
			t.Fatal("missing ownership matched")
		}
	}
	if _, err := NewScopedProcessPathRegexItem([]string{".*"}, "unknown"); err == nil {
		t.Fatal("unknown scope accepted")
	}
	if _, err := NewDefaultHeadlessRule(context.Background(), option.DefaultHeadlessRule{ProcessPathScope: "owner"}); err == nil {
		t.Fatal("scope without a path accepted")
	}
}
