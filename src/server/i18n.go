package server

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/webappsgo/casanon/src/common/i18n"
)

func translateAdmin(r *http.Request, key string) string {
	return i18n.T(preferredLanguage(r), key)
}

func translateAdminFallback(r *http.Request, key, fallback string) string {
	value := translateAdmin(r, key)
	if value == key {
		return fallback
	}
	return value
}

func translateTemplate(language, key string) string {
	return i18n.T(language, key)
}

func translateTemplateValue(language, key, name, value string) string {
	return strings.ReplaceAll(i18n.T(language, key), "{"+name+"}", value)
}

func translateTemplateCount(language, key string, count int) string {
	return translateTemplateValue(language, key, "count", strconv.Itoa(count))
}
