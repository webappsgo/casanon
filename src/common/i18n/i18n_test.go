package i18n

import (
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"testing"
)

func TestKeyConsistency(t *testing.T) {
	if problems := validateCatalogs(catalogs); len(problems) != 0 {
		sort.Strings(problems)
		t.Fatalf("locale catalogs are invalid:\n%s", strings.Join(problems, "\n"))
	}
}

func TestLocalesFS(t *testing.T) {
	entries, err := fs.ReadDir(localeFiles, "locales")
	if err != nil {
		t.Fatalf("read embedded locales: %v", err)
	}
	files := make(map[string]bool)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		language := strings.TrimSuffix(entry.Name(), ".json")
		files[language] = true
		if len(catalogs[language]) == 0 {
			t.Errorf("embedded locale %q has no messages", language)
		}
	}
	for _, language := range []string{"en", "es", "fr", "de", "it", "ar"} {
		if !files[language] {
			t.Errorf("embedded locale file %s.json is missing", language)
		}
	}
	if got, want := len(files), len(catalogs); got != want {
		t.Errorf("embedded locale files=%d, loaded catalogs=%d", got, want)
	}
	for language := range catalogs {
		if !files[language] {
			t.Errorf("loaded locale %q has no embedded file", language)
		}
	}
}

func TestUnsupportedLanguageFallsBackToEnglish(t *testing.T) {
	const key = "admin.security.settings.current_value"
	if got, want := T("xx", key), catalogs["en"][key]; got != want {
		t.Fatalf("T(unsupported locale) = %q, want %q", got, want)
	}
	if got := fmt.Sprint(T("ar", key)); got == key {
		t.Fatalf("T(ar, %q) returned its key", key)
	}
}

func TestDirectionUsesLocaleMetadata(t *testing.T) {
	for language, want := range map[string]string{
		"en": "ltr", "es": "ltr", "fr": "ltr", "de": "ltr", "it": "ltr", "ar": "rtl",
	} {
		if got := Direction(language); got != want {
			t.Errorf("Direction(%q) = %q, want %q", language, got, want)
		}
	}
	if got := Direction("unsupported"); got != "ltr" {
		t.Errorf("Direction(unsupported) = %q, want ltr fallback", got)
	}
}
