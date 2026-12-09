package cli_test

import (
	"bufio"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/internal/unsealx"
)

// fakeSocket answers like the pclited unseal socket: "right" opens.
func fakeSocket(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "unseal.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			var req map[string]string
			_ = json.NewDecoder(bufio.NewReader(conn)).Decode(&req)
			reply := map[string]any{"ok": true}
			if req["op"] == "unseal" && req["passphrase"] != "right" {
				reply = map[string]any{"ok": false, "error": "bad_passphrase"}
			}
			_ = json.NewEncoder(conn).Encode(reply)
			_ = conn.Close()
		}
	}()
	return path
}

func TestUnsealAndSealCommands(t *testing.T) {
	sock := fakeSocket(t)
	x := newTool(t)
	x.lang = "pt-BR"
	x.mustRun([]string{"right"}, "unseal", "--socket", sock)
	if !strings.Contains(x.out.String(), "instância aberta") {
		t.Fatalf("unseal output: %q", x.out.String())
	}
	if code := x.run([]string{"wrong"}, "unseal", "--socket", sock); code != 1 || !strings.Contains(x.err.String(), "senha errada") {
		t.Fatalf("wrong passphrase: exit %d %q", code, x.err.String())
	}
	x.mustRun(nil, "seal", "--socket", sock)
	if !strings.Contains(x.out.String(), "instância selada") {
		t.Fatalf("seal output: %q", x.out.String())
	}
	if code := x.run(nil, "seal", "--socket", filepath.Join(t.TempDir(), "none.sock")); code != 1 {
		t.Fatalf("missing socket: exit %d", code)
	}
	if !hasRecord(x.auditRecords(), "unseal", "security") || !hasRecord(x.auditRecords(), "seal", "info") {
		t.Fatal("unseal/seal not audited")
	}
}

// fakeSealedServer imitates the remote unseal routes with the real exchange.
func fakeSealedServer(t *testing.T) (url, ca string, opened *atomic.Bool) {
	t.Helper()
	opened = &atomic.Bool{}
	var mu sync.Mutex
	sessions := map[string]*ecdh.PrivateKey{}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/unseal/start", func(w http.ResponseWriter, _ *http.Request) {
		id, priv, _ := unsealx.NewSession()
		mu.Lock()
		sessions[id] = priv
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]string{"id": id, "public_key": base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())})
	})
	mux.HandleFunc("POST /v1/unseal", func(w http.ResponseWriter, r *http.Request) {
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		dec := func(k string) []byte { b, _ := base64.StdEncoding.DecodeString(in[k]); return b }
		mu.Lock()
		priv := sessions[in["id"]]
		delete(sessions, in["id"])
		mu.Unlock()
		pass, err := unsealx.Open(priv, unsealx.Message{ID: in["id"], PublicKey: dec("public_key"), Nonce: dec("nonce"), Ciphertext: dec("ciphertext")})
		if err != nil || string(pass) != "right" {
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"error":{"code":"bad_passphrase","message":"senha errada"}}`))
			return
		}
		opened.Store(true)
		w.WriteHeader(204)
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	ca = filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	return srv.URL, ca, opened
}

func TestRemoteUnsealCommand(t *testing.T) {
	url, ca, opened := fakeSealedServer(t)
	x := newTool(t)
	x.lang = "pt-BR"
	if code := x.run([]string{"wrong"}, "unseal", "--server", url, "--ca", ca); code != 1 || !strings.Contains(x.err.String(), "senha errada") {
		t.Fatalf("wrong passphrase: exit %d %q", code, x.err.String())
	}
	x.mustRun([]string{"right"}, "unseal", "--server", url, "--ca", ca)
	if !opened.Load() {
		t.Fatal("server not opened")
	}
	if code := x.run(nil, "unseal"); code != 2 {
		t.Fatalf("no target: exit %d", code)
	}
}

func TestSealEnableCommand(t *testing.T) {
	sock := fakeSocket(t)
	x := newTool(t)
	x.lang = "pt-BR"
	x.mustRun([]string{"novo selo com tamanho suficiente", "novo selo com tamanho suficiente"}, "seal", "--socket", sock, "--enable")
	if !strings.Contains(x.out.String(), "selo habilitado de vez") {
		t.Fatalf("output: %q", x.out.String())
	}
	if code := x.run([]string{"a", "b"}, "seal", "--socket", sock, "--enable"); code != 1 {
		t.Fatalf("mismatched passphrases: exit %d", code)
	}
}

func TestUserUnblockCommand(t *testing.T) {
	sock := fakeSocket(t)
	x := newTool(t)
	x.lang = "pt-BR"
	x.mustRun(nil, "user", "unblock", "--socket", sock, "--name", "alice")
	if !strings.Contains(x.out.String(), "alice desbloqueado") {
		t.Fatalf("output: %s", x.out.String())
	}
	if code := x.run(nil, "user", "unblock", "--socket", sock); code != 2 && code != 1 {
		t.Fatalf("missing --name: exit %d", code)
	}
}

func TestUserRevokeCommand(t *testing.T) {
	sock := fakeSocket(t)
	x := newTool(t)
	x.mustRun(nil, "user", "revoke", "--socket", sock, "--name", "alice")
	if !strings.Contains(x.out.String(), "alice revoked") {
		t.Fatalf("output: %s", x.out.String())
	}
}
