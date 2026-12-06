package srs

import (
	"bytes"
	"github.com/sagernet/sing-box/option"
	"strings"
	"testing"
)

func TestMeshScopedRuleCannotLoseScope(t *testing.T) {
	var output bytes.Buffer
	rules := option.PlainRuleSet{Rules: []option.HeadlessRule{{Type: "default", DefaultOptions: option.DefaultHeadlessRule{ProcessPathRegex: []string{".*"}, ProcessPathScope: "owner"}}}}
	if err := Write(&output, rules, 5); err == nil || !strings.Contains(err.Error(), "process_path_scope") {
		t.Fatalf("scope lost on SRS compilation: %v", err)
	}
}
