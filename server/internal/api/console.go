package api

import (
	"io/fs"
	"net/http"
	"strings"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/web"
)

// Web SQL console (ARCHITECTURE D27): static files and the texts of the page
// in the client's language. The page talks to the same /v1 routes as any
// client, so it gets no extra power; it is served also while sealed (it
// then shows the not_ready answer of the API).
func (s *server) routeConsole(mux *http.ServeMux) {
	s.route(mux, "GET", "/console", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/console/", http.StatusMovedPermanently)
	})
	s.route(mux, "GET", "/{$}", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, s.entryPage(), http.StatusFound)
	})
	s.route(mux, "GET", "/console/{$}", s.consoleFile("index.html"))
	s.route(mux, "GET", "/console/{file}", func(w http.ResponseWriter, r *http.Request) {
		if name := r.PathValue("file"); name == "texts.json" {
			s.consoleTexts(w, r)
		} else {
			s.consoleFile(name)(w, r)
		}
	})
}

// entryPage is where the address alone leads: the setup of a new instance
// (D40), the unseal page while sealed, the sign-in once open.
func (s *server) entryPage() string {
	switch {
	case s.opts.Setup != nil && s.opts.Setup.Needed():
		return "/console/setup.html"
	case s.opts.Current() == nil:
		return "/console/unseal.html"
	}
	return "/console/"
}

func (s *server) consoleFile(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctype := web.ContentType(name)
		body, err := fs.ReadFile(web.Files, name)
		if ctype == "" || err != nil {
			s.notFound(w, r)
			return
		}
		h := w.Header()
		h.Set("Content-Type", ctype)
		h.Set("Content-Security-Policy", web.CSP)
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}
}

// consoleTexts answers the "web." texts of the client's language.
func (s *server) consoleTexts(w http.ResponseWriter, r *http.Request) {
	out := map[string]string{}
	for k, v := range s.opts.Texts.For(r.Header.Get("Accept-Language"), s.opts.Lang) {
		if strings.HasPrefix(k, "web.") {
			out[k] = v
		}
	}
	s.reply(w, http.StatusOK, out)
}
