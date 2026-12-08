// Package locales holds the user-facing texts of pclited, one JSON file per
// language, embedded in the binary.
package locales

import (
	"embed"
	"strings"

	common "github.com/leecorp-labs/PolyCipherLite/locales"
)

//go:embed *.json
var files embed.FS

// Set holds the catalog of every supported language.
type Set map[string]common.Catalog

// Languages lists the supported languages; the first is the default.
var Languages = []string{"en", "pt-BR"}

// Load reads every catalog.
func Load() (Set, error) {
	s := Set{}
	for _, lang := range Languages {
		c, err := common.LoadFS(files, lang)
		if err != nil {
			return nil, err
		}
		s[lang] = c
	}
	return s, nil
}

// For picks the catalog for an Accept-Language header, falling back to
// fallback (configured default) and then to the first language.
func (s Set) For(acceptLanguage, fallback string) common.Catalog {
	for _, part := range strings.Split(acceptLanguage, ",") {
		tag := strings.ToLower(strings.TrimSpace(strings.SplitN(part, ";", 2)[0]))
		switch {
		case strings.HasPrefix(tag, "pt"):
			return s["pt-BR"]
		case strings.HasPrefix(tag, "en"):
			return s["en"]
		}
	}
	if c, ok := s[fallback]; ok {
		return c
	}
	return s[Languages[0]]
}
