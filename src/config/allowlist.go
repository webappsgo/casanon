package config

import (
	"github.com/webappsgo/casanon/src/allowlist"
)

func parseAllowlistEntries(raw any) ([]allowlist.Entry, bool) {
	var values []any
	switch entries := raw.(type) {
	case []any:
		values = entries
	case []allowlist.Entry:
		return append([]allowlist.Entry(nil), entries...), true
	default:
		return nil, false
	}
	result := make([]allowlist.Entry, 0, len(values))
	for _, value := range values {
		fields, ok := value.(map[string]any)
		if !ok {
			return nil, false
		}
		for key := range fields {
			if key != "cidr" && key != "description" {
				return nil, false
			}
		}
		cidr, ok := fields["cidr"].(string)
		if !ok {
			return nil, false
		}
		description, ok := fields["description"].(string)
		if !ok && fields["description"] != nil {
			return nil, false
		}
		result = append(result, allowlist.Entry{CIDR: cidr, Description: description, AddedBy: "config"})
	}
	return result, true
}
