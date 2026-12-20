package i18n

import (
	"embed"
	"encoding/json"
	"io/fs"
	"regexp"
	"sort"
	"strings"
)

//go:embed locales/*.json
var localeFiles embed.FS

var interpolationPattern = regexp.MustCompile(`\{([A-Za-z_][A-Za-z0-9_]*)\}`)
var forbiddenFormatPattern = regexp.MustCompile(`%[0-9]*[sd]|\{[0-9]+\}`)

var catalogs = loadCatalogs()

func loadCatalogs() map[string]map[string]string {
	entries, err := fs.ReadDir(localeFiles, "locales")
	if err != nil {
		panic(err)
	}
	catalogs := make(map[string]map[string]string, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		data, err := localeFiles.ReadFile("locales/" + entry.Name())
		if err != nil {
			panic(err)
		}
		var document map[string]any
		if err := json.Unmarshal(data, &document); err != nil {
			panic(err)
		}
		language := strings.TrimSuffix(entry.Name(), ".json")
		messages := make(map[string]string)
		if err := flattenCatalog(document, "", messages); err != nil {
			panic(err)
		}
		catalogs[language] = messages
	}
	if len(catalogs["en"]) == 0 {
		panic("English translation catalog is missing or empty")
	}
	return catalogs
}

func flattenCatalog(document map[string]any, prefix string, messages map[string]string) error {
	for key, raw := range document {
		name := key
		if prefix != "" {
			name = prefix + "." + key
		}
		if nested, ok := raw.(map[string]any); ok {
			if err := flattenCatalog(nested, name, messages); err != nil {
				return err
			}
			continue
		}
		value, ok := raw.(string)
		if !ok {
			return fs.ErrInvalid
		}
		messages[name] = value
	}
	return nil
}

// T returns a localized message and falls back to English when a translation
// or locale is unavailable.
func T(language, key string) string {
	language = normalizeLanguage(language)
	if message, ok := catalogs[language][key]; ok && message != "" {
		return message
	}
	if message, ok := catalogs["en"][key]; ok {
		return message
	}
	return key
}

// Direction returns the text direction declared by a locale's metadata.
func Direction(language string) string {
	language = normalizeLanguage(language)
	if catalogs[language]["meta.direction"] == "rtl" {
		return "rtl"
	}
	return "ltr"
}

func validateCatalogs(all map[string]map[string]string) []string {
	var problems []string
	english, ok := all["en"]
	if !ok || len(english) == 0 {
		return []string{"English translation catalog is missing or empty"}
	}
	required := []string{"en", "es", "fr", "de", "it", "ar"}
	for _, language := range required {
		if _, exists := all[language]; !exists {
			problems = append(problems, "required locale is missing: "+language)
		}
	}
	keys := make([]string, 0, len(english))
	for key, value := range english {
		keys = append(keys, key)
		if value == "" {
			problems = append(problems, "empty English value: "+key)
		}
		if forbiddenFormatPattern.MatchString(value) {
			problems = append(problems, "forbidden format placeholder in en: "+key)
		}
	}
	sort.Strings(keys)
	for language, catalog := range all {
		for _, key := range keys {
			value, exists := catalog[key]
			if !exists {
				problems = append(problems, language+" is missing key: "+key)
				continue
			}
			if value == "" {
				problems = append(problems, language+" has an empty value: "+key)
			}
			if forbiddenFormatPattern.MatchString(value) {
				problems = append(problems, "forbidden format placeholder in "+language+": "+key)
			}
			if !sameInterpolationVariables(english[key], value) {
				problems = append(problems, language+" has mismatched placeholders: "+key)
			}
		}
		for key := range catalog {
			if _, exists := english[key]; !exists {
				problems = append(problems, language+" has extra key: "+key)
			}
		}
		if catalog["meta.language"] != language {
			problems = append(problems, language+" has incorrect meta.language")
		}
		for _, key := range []string{"meta.name", "meta.native_name"} {
			if strings.TrimSpace(catalog[key]) == "" {
				problems = append(problems, language+" has empty "+key)
			}
		}
		direction := catalog["meta.direction"]
		if direction != "ltr" && direction != "rtl" {
			problems = append(problems, language+" has invalid meta.direction")
		}
	}
	return problems
}

func sameInterpolationVariables(source, translated string) bool {
	left := interpolationPattern.FindAllString(source, -1)
	right := interpolationPattern.FindAllString(translated, -1)
	if len(left) != len(right) {
		return false
	}
	counts := make(map[string]int, len(left))
	for _, variable := range left {
		counts[variable]++
	}
	for _, variable := range right {
		counts[variable]--
	}
	for _, count := range counts {
		if count != 0 {
			return false
		}
	}
	return true
}

// Languages returns the registered locale identifiers in stable order.
func Languages() []string {
	languages := make([]string, 0, len(catalogs))
	for language := range catalogs {
		languages = append(languages, language)
	}
	sort.Strings(languages)
	return languages
}

func normalizeLanguage(language string) string {
	language = strings.ToLower(strings.TrimSpace(language))
	if separator := strings.IndexAny(language, "-_"); separator >= 0 {
		language = language[:separator]
	}
	if _, ok := catalogs[language]; ok {
		return language
	}
	return "en"
}
