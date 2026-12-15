// Package api is the HTTP interface of pclited. Every response is JSON with
// messages in the client's language, protective headers and a body size
// limit. Login and sessions are stage 9c; table resources come in 9d.
package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/internal/unsealx"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/audit"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/gate"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/metrics"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/state"
	"github.com/leecorp-labs/PolyCipherLite/server/locales"
)

// MaxBody is the largest request body accepted.
const MaxBody = 1 << 20

// Options configures the handler.
type Options struct {
	Texts locales.Set
	Lang  string     // default language
	Audit *audit.Log // nil disables auditing
	// Current returns the open instance (logins, database pools, policy), or
	// nil while sealed (stage 10); nil Current means always sealed.
	Current func() *state.Runtime
	// Gate, in sealed mode, serves the remote unseal routes (stage 10b).
	Gate *gate.Gate
	// LoginPlaintext accepts the passphrase itself in /v1/login
	// (PCLITE_LOGIN_PLAINTEXT, default on); false = only the login exchange.
	LoginPlaintext bool
	// WebConsole serves the web SQL console under /console/
	// (PCLITE_WEB_CONSOLE, default on).
	WebConsole bool
	// Setup, set with PCLITE_WEB_SETUP on a new instance, serves the first
	// setup from the web (ARCHITECTURE D40); nil = no setup routes.
	Setup Setup
	// Metrics counts and times every request by route pattern (D49); nil =
	// no metrics.
	Metrics *metrics.Registry
	// DataDir is the folder of the databases, for the free disk space shown
	// by GET /v1/status.
	DataDir string
}

type server struct {
	opts      Options
	adminPool *unsealx.Pool // one-time keys for passphrases sent by administrators (D35, D36)
	setupPool *unsealx.Pool // one-time keys for the first setup (D40)
	registry  []routeInfo   // every route, for GET /v1/routes
}

// routeInfo is one method and path of the API.
type routeInfo struct {
	Method string `json:"method"`
	Path   string `json:"path"`
}

// New returns the HTTP handler of the API.
func New(o Options) http.Handler {
	if o.Current == nil {
		o.Current = func() *state.Runtime { return nil }
	}
	s := &server{opts: o, adminPool: unsealx.NewPool(60*time.Second, 64, nil), setupPool: unsealx.NewPool(60*time.Second, 16, nil)}
	mux := http.NewServeMux()
	s.route(mux, "GET", "/healthz", s.health)
	s.route(mux, "GET", "/readyz", s.ready)
	s.route(mux, "POST", "/v1/login/start", s.open(s.loginStart))
	s.route(mux, "POST", "/v1/login", s.open(s.login))
	s.route(mux, "POST", "/v1/logout", s.open(s.logout))
	s.route(mux, "GET", "/v1/session", s.open(s.session))
	s.routeTables(mux)
	s.route(mux, "POST", "/v1/sql", s.open(s.sqlQuery))
	s.route(mux, "POST", "/v1/db/{db}/sql", s.open(s.sqlQuery))
	s.routeQueries(mux)
	if o.Gate != nil {
		s.routeUnseal(mux)
	}
	s.routeSetup(mux)
	s.routeAdmin(mux)
	s.routeSettings(mux)
	s.routeDatabases(mux)
	s.routeKeys(mux)
	s.routeRoles(mux)
	s.routeStatus(mux)
	if o.WebConsole {
		s.routeConsole(mux)
	}
	mux.HandleFunc("/", s.notFound)
	if o.Metrics != nil {
		return o.Metrics.Middleware(func(r *http.Request) string { return routeOf(mux, r) }, s.protect(mux))
	}
	return s.protect(mux)
}

// route registers h for method and path, and a JSON 405 for the other
// methods (otherwise the catch-all "/" would answer 404).
func (s *server) route(mux *http.ServeMux, method, path string, h http.HandlerFunc) {
	s.routes(mux, path, []methodHandler{{method, h}})
}

type methodHandler struct {
	method string
	h      http.HandlerFunc
}

// routes registers several methods on one path, with a single JSON 405.
func (s *server) routes(mux *http.ServeMux, path string, hs []methodHandler) {
	allow := make([]string, len(hs))
	for i, mh := range hs {
		s.registry = append(s.registry, routeInfo{Method: mh.method, Path: path})
		mux.HandleFunc(mh.method+" "+path, mh.h)
		allow[i] = mh.method
	}
	mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Allow", strings.Join(allow, ", "))
		s.fail(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
	})
}

// errorBody is the shape of every error: a stable code for programs and a
// message in the client's language.
type errorBody struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// fail answers status with code; the message is the text of "err.<code>".
func (s *server) fail(w http.ResponseWriter, r *http.Request, status int, code string) {
	var e errorBody
	e.Error.Code, e.Error.Message = code, s.text(r, "err."+code)
	s.reply(w, status, e)
}

// protect adds headers and limits shared by every response.
func (s *server) protect(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Type", "application/json; charset=utf-8")
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Strict-Transport-Security", "max-age=63072000")
		r.Body = http.MaxBytesReader(w, r.Body, MaxBody)
		next.ServeHTTP(w, r)
	})
}

func (s *server) text(r *http.Request, key string) string {
	return s.opts.Texts.For(r.Header.Get("Accept-Language"), s.opts.Lang).T(key)
}

func (s *server) encode(w http.ResponseWriter, v any) {
	_ = json.NewEncoder(w).Encode(v)
}

func (s *server) reply(w http.ResponseWriter, code int, v any) {
	w.WriteHeader(code)
	s.encode(w, v)
}

func (s *server) health(w http.ResponseWriter, r *http.Request) {
	s.reply(w, http.StatusOK, map[string]string{"status": s.text(r, "status.ok")})
}

// openHandler serves a request that needs the open instance.
type openHandler func(http.ResponseWriter, *http.Request, *state.Runtime)

// open answers not_ready while sealed and passes the runtime otherwise.
func (s *server) open(h openHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rt := s.opts.Current()
		if rt == nil {
			s.fail(w, r, http.StatusServiceUnavailable, "not_ready")
			return
		}
		h(w, r, rt)
	}
}

func (s *server) ready(w http.ResponseWriter, r *http.Request) {
	if s.opts.Current() == nil {
		s.reply(w, http.StatusServiceUnavailable, map[string]string{"status": s.text(r, "status.not_ready")})
		return
	}
	s.reply(w, http.StatusOK, map[string]string{"status": s.text(r, "status.ok")})
}

func (s *server) notFound(w http.ResponseWriter, r *http.Request) {
	s.fail(w, r, http.StatusNotFound, "not_found")
}

// routeOf is the pattern that serves r, without its method: a metrics label
// that never holds a table, key or user name.
func routeOf(mux *http.ServeMux, r *http.Request) string {
	_, pattern := mux.Handler(r)
	if _, path, ok := strings.Cut(pattern, " "); ok {
		return path
	}
	return pattern
}
