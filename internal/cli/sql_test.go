package cli_test

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/internal/unsealx"
)

// fakeServer imitates the pclited routes used by pclite sql.
func fakeServer(t *testing.T, sqlStatus int, sqlBody string) (url, caFile string, logouts *atomic.Int32) {
	t.Helper()
	logouts = &atomic.Int32{}
	mux := http.NewServeMux()
	pool := unsealx.NewPool(time.Minute, 4, nil)
	mux.HandleFunc("POST /v1/login/start", func(w http.ResponseWriter, _ *http.Request) {
		id, pub, _ := pool.Start()
		_ = json.NewEncoder(w).Encode(map[string]string{"id": id, "public_key": base64.StdEncoding.EncodeToString(pub)})
	})
	mux.HandleFunc("POST /v1/login", func(w http.ResponseWriter, r *http.Request) {
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in["user"] != "dana" || in["passphrase"] != "" || loginPass(pool, in) != "dana pass" {
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"error":{"code":"bad_login","message":"usuário ou senha inválidos"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"token":"t0k"}`))
	})
	sqlHandler := func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer t0k" || r.Header.Get("Accept-Language") == "" {
			w.WriteHeader(401)
			return
		}
		w.WriteHeader(sqlStatus)
		_, _ = w.Write([]byte(sqlBody))
	}
	mux.HandleFunc("POST /v1/sql", sqlHandler)
	mux.HandleFunc("POST /v1/db/sales/sql", sqlHandler)
	mux.HandleFunc("POST /v1/logout", func(w http.ResponseWriter, _ *http.Request) {
		logouts.Add(1)
		w.WriteHeader(204)
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	caFile = t.TempDir() + "/ca.pem"
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caFile, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	return srv.URL, caFile, logouts
}

// loginPass opens the passphrase of an exchange login, as pclited does.
func loginPass(pool *unsealx.Pool, in map[string]string) string {
	priv, ok := pool.Take(in["id"])
	if !ok {
		return ""
	}
	dec := base64.StdEncoding.DecodeString
	pub, _ := dec(in["public_key"])
	nonce, _ := dec(in["nonce"])
	ct, _ := dec(in["ciphertext"])
	pass, err := unsealx.OpenFor(priv, unsealx.Message{ID: in["id"], PublicKey: pub, Nonce: nonce, Ciphertext: ct}, unsealx.LoginInfo, in["user"])
	if err != nil {
		return ""
	}
	return string(pass)
}

func TestSQLCommand(t *testing.T) {
	url, ca, logouts := fakeServer(t, 200, `{"columns":["id","email","salary"],"rows":[["u0","ana@example.com",{"encrypted":true}],["u1",null,2]],"truncated":true}`)
	x := newTool(t)
	x.lang = "pt-BR"
	x.mustRun([]string{"dana pass"}, "sql", "--server", url, "--ca", ca, "--user", "dana", "--query", "SELECT id, email, salary FROM users")
	out := x.out.String()
	for _, want := range []string{"id", "ana@example.com", "[cifrado]", "NULL", "2"} {
		if !strings.Contains(out, want) {
			t.Fatalf("output lacks %q:\n%s", want, out)
		}
	}
	if !strings.Contains(x.err.String(), "resultado cortado") || logouts.Load() != 1 {
		t.Fatalf("truncation note or logout missing: %q, logouts=%d", x.err.String(), logouts.Load())
	}
}

func TestSQLCommandErrors(t *testing.T) {
	url, ca, logouts := fakeServer(t, 400, `{"error":{"code":"sql_denied","message":"no console só é permitido ler as tabelas em que você tem leitura"}}`)
	x := newTool(t)
	if code := x.run([]string{"dana pass"}, "sql", "--server", url, "--ca", ca, "--user", "dana", "--query", "DELETE FROM users"); code != 1 ||
		!strings.Contains(x.err.String(), "no console só é permitido") || logouts.Load() != 1 {
		t.Fatalf("server error: exit %d %q logouts=%d", code, x.err.String(), logouts.Load())
	}
	if code := x.run([]string{"wrong"}, "sql", "--server", url, "--ca", ca, "--user", "dana", "--query", "SELECT 1"); code != 1 ||
		!strings.Contains(x.err.String(), "usuário ou senha inválidos") {
		t.Fatalf("bad login: exit %d %q", code, x.err.String())
	}
	if code := x.run([]string{"dana pass"}, "sql", "--server", url, "--user", "dana", "--query", "SELECT 1"); code != 1 {
		t.Fatalf("untrusted certificate accepted: exit %d", code)
	}
	if code := x.run(nil, "sql", "--server", url, "--user", "dana"); code != 2 {
		t.Fatalf("missing --query: exit %d", code)
	}
}

// TestSQLCommandDatabase: --database sends the query to /v1/db/<name>/sql.
func TestSQLCommandDatabase(t *testing.T) {
	url, ca, _ := fakeServer(t, 200, `{"columns":["n"],"rows":[[7]],"truncated":false}`)
	x := newTool(t)
	x.mustRun([]string{"dana pass"}, "sql", "--server", url, "--ca", ca, "--user", "dana", "--database", "sales", "--query", "SELECT count(*) AS n FROM orders")
	if !strings.Contains(x.out.String(), "7") {
		t.Fatalf("output: %s", x.out.String())
	}
	if code := x.run([]string{"dana pass"}, "sql", "--server", url, "--ca", ca, "--user", "dana", "--database", "none", "--query", "SELECT 1"); code != 1 {
		t.Fatalf("unknown database: exit %d", code)
	}
}
