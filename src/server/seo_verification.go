package server

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

type SEOVerificationMeta struct {
	Name     string
	Property string
	Content  string
}

var verificationCodePatterns = map[string]*regexp.Regexp{
	"google":    regexp.MustCompile(`^[A-Za-z0-9_-]{1,43}$`),
	"bing":      regexp.MustCompile(`^[A-F0-9]{1,32}$`),
	"yandex":    regexp.MustCompile(`^[a-f0-9]{1,32}$`),
	"baidu":     regexp.MustCompile(`^[A-Za-z0-9]{1,32}$`),
	"pinterest": regexp.MustCompile(`^[a-f0-9]{1,32}$`),
	"facebook":  regexp.MustCompile(`^[a-z0-9]{1,64}$`),
}

func validVerificationCode(provider, code string) bool {
	if code == "" {
		return true
	}
	pattern, ok := verificationCodePatterns[provider]
	return ok && pattern.MatchString(code)
}

func parseVerificationTags(text string) ([]map[string]any, error) {
	var tags []map[string]any
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		key, content, found := strings.Cut(line, "=")
		key, content = strings.TrimSpace(key), strings.TrimSpace(content)
		if !found || content == "" || utf8.RuneCountInString(content) > 256 {
			return nil, fmt.Errorf("invalid custom verification tag")
		}
		attribute := "name"
		if strings.HasPrefix(key, "property:") {
			attribute = "property"
			key = strings.TrimPrefix(key, "property:")
		}
		if !regexp.MustCompile(`^[A-Za-z0-9_:-]+$`).MatchString(key) {
			return nil, fmt.Errorf("invalid custom verification tag name")
		}
		tags = append(tags, map[string]any{attribute: key, "content": content})
	}
	if len(tags) > 20 {
		return nil, fmt.Errorf("too many custom verification tags")
	}
	return tags, nil
}

func validateCustomVerificationTags(value any) bool {
	var items []any
	switch values := value.(type) {
	case []any:
		items = values
	case []map[string]any:
		for _, item := range values {
			items = append(items, item)
		}
	default:
		return false
	}
	if len(items) > 20 {
		return false
	}
	for _, raw := range items {
		item, ok := raw.(map[string]any)
		if !ok {
			return false
		}
		name, hasName := item["name"].(string)
		property, hasProperty := item["property"].(string)
		content, hasContent := item["content"].(string)
		if hasName == hasProperty || !hasContent || strings.TrimSpace(content) == "" || utf8.RuneCountInString(content) > 256 || strings.ContainsAny(content, "\x00\r\n") {
			return false
		}
		key := name
		if hasProperty {
			key = property
		}
		if !regexp.MustCompile(`^[A-Za-z0-9_:-]+$`).MatchString(key) {
			return false
		}
		if len(item) != 2 {
			return false
		}
	}
	return true
}

func seoVerificationTags(settings map[string]any) []SEOVerificationMeta {
	providers := []struct{ key, name, property string }{
		{"google", "google-site-verification", ""},
		{"bing", "msvalidate.01", ""},
		{"yandex", "yandex-verification", ""},
		{"baidu", "baidu-site-verification", ""},
		{"pinterest", "p:domain_verify", ""},
		{"facebook", "", "fb:domain_verification"},
	}
	var result []SEOVerificationMeta
	for _, provider := range providers {
		content := settingString(settings, "seo.verification."+provider.key)
		if content == "" || !validVerificationCode(provider.key, content) {
			continue
		}
		result = append(result, SEOVerificationMeta{Name: provider.name, Property: provider.property, Content: content})
	}
	appendCustom := func(items []any) {
		for _, raw := range items {
			item, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			name, _ := item["name"].(string)
			property, _ := item["property"].(string)
			content, _ := item["content"].(string)
			if content != "" && (name != "") != (property != "") && regexp.MustCompile(`^[A-Za-z0-9_:-]+$`).MatchString(name+property) && utf8.RuneCountInString(content) <= 256 {
				result = append(result, SEOVerificationMeta{Name: name, Property: property, Content: content})
			}
		}
	}
	switch values := settings["seo.verification.custom"].(type) {
	case []any:
		appendCustom(values)
	case []map[string]any:
		items := make([]any, 0, len(values))
		for _, value := range values {
			items = append(items, value)
		}
		appendCustom(items)
	}
	return result
}

func verificationTagsText(value any) string {
	var items []any
	switch values := value.(type) {
	case []any:
		items = values
	case []map[string]any:
		for _, item := range values {
			items = append(items, item)
		}
	}
	var lines []string
	for _, raw := range items {
		item, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		name, hasName := item["name"].(string)
		property, hasProperty := item["property"].(string)
		content, hasContent := item["content"].(string)
		if !hasContent || hasName == hasProperty {
			continue
		}
		if hasProperty {
			lines = append(lines, "property:"+property+"="+content)
		} else {
			lines = append(lines, name+"="+content)
		}
	}
	return strings.Join(lines, "\n")
}
