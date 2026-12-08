// Package web holds the static files of the web SQL console (PROPOSALS
// P12): plain HTML, CSS and JavaScript written for this project, no external
// library, no CDN. They are embedded in the binary and served by the api
// package under /console/ with a strict Content-Security-Policy.
package web

import (
	"embed"
	"io/fs"
	"path"
)

//go:embed static
var static embed.FS

// Files is the console file tree (index.html, console.js, ...).
var Files, _ = fs.Sub(static, "static")

// CSP allows only this server's own scripts, styles and API calls.
const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; " +
	"base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// ContentType returns the media type of a console file, or "" when the
// extension is not served.
func ContentType(name string) string {
	switch path.Ext(name) {
	case ".html":
		return "text/html; charset=utf-8"
	case ".js":
		return "text/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	}
	return ""
}
