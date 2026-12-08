// Package locales holds the user-facing texts of the pclite command-line
// tool, one JSON file per language, embedded in the binary, and the loader
// other programs of the project use for their own catalogs.
package locales

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"strings"
)

//go:embed *.json
var files embed.FS

// Default is the language used when no other matches.
const Default = "en"

// Catalog maps message keys to texts (fmt verbs for arguments).
type Catalog map[string]string

// Load returns the pclite catalog of lang ("pt-BR", "en"), falling back to
// Default.
func Load(lang string) (Catalog, error) { return LoadFS(files, lang) }

// LoadFS returns the catalog of lang from fsys (files named <lang>.json),
// falling back to Default. Other programs embed their own texts this way.
func LoadFS(fsys fs.FS, lang string) (Catalog, error) {
	raw, err := fs.ReadFile(fsys, lang+".json")
	if err != nil {
		raw, err = fs.ReadFile(fsys, Default+".json")
		if err != nil {
			return nil, err
		}
	}
	var c Catalog
	return c, json.Unmarshal(raw, &c)
}

// Pick chooses the language from an explicit setting (PCLITE_LANG) or the
// system locale (LANG, e.g. "pt_BR.UTF-8").
func Pick(explicit, system string) string {
	if explicit != "" {
		return explicit
	}
	if strings.HasPrefix(strings.ToLower(system), "pt") {
		return "pt-BR"
	}
	return Default
}

// T returns the text of key formatted with args, or the key itself when the
// catalog lacks it.
func (c Catalog) T(key string, args ...any) string {
	s, ok := c[key]
	if !ok {
		return key
	}
	if len(args) == 0 {
		return s
	}
	return fmt.Sprintf(s, args...)
}
