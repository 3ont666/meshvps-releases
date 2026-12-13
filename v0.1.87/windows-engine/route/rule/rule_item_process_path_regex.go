package rule

import (
	"regexp"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
)

var _ RuleItem = (*ProcessPathRegexItem)(nil)

type ProcessPathRegexItem struct {
	matchers    []*regexp.Regexp
	description string
	scope       string
}

func NewProcessPathRegexItem(expressions []string) (*ProcessPathRegexItem, error) {
	return NewScopedProcessPathRegexItem(expressions, "")
}

func NewScopedProcessPathRegexItem(expressions []string, scope string) (*ProcessPathRegexItem, error) {
	if scope != "" && scope != "actual" && scope != "owner" && scope != "any" {
		return nil, E.New("invalid process_path_scope")
	}
	matchers := make([]*regexp.Regexp, 0, len(expressions))
	for i, regex := range expressions {
		matcher, err := regexp.Compile(regex)
		if err != nil {
			return nil, E.Cause(err, "parse expression ", i)
		}
		matchers = append(matchers, matcher)
	}
	description := "process_path_regex="
	eLen := len(expressions)
	if eLen == 1 {
		description += expressions[0]
	} else if eLen > 3 {
		description += F.ToString("[", strings.Join(expressions[:3], " "), "]")
	} else {
		description += F.ToString("[", strings.Join(expressions, " "), "]")
	}
	if scope != "" {
		description += " scope=" + scope
	}
	return &ProcessPathRegexItem{matchers, description, scope}, nil
}

func (r *ProcessPathRegexItem) Match(metadata *adapter.InboundContext) bool {
	if metadata.ProcessInfo == nil {
		return false
	}
	for _, matcher := range r.matchers {
		if (r.scope != "owner" && metadata.ProcessInfo.ProcessPath != "" && matcher.MatchString(metadata.ProcessInfo.ProcessPath)) ||
			(r.scope != "actual" && metadata.ProcessInfo.OwnerProcessPath != "" && matcher.MatchString(metadata.ProcessInfo.OwnerProcessPath)) {
			return true
		}
	}
	return false
}

func (r *ProcessPathRegexItem) String() string {
	return r.description
}
