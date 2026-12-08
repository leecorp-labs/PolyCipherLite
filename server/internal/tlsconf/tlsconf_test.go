package tlsconf_test

import (
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/testcert"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/tlsconf"
)

func serve(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = cfg
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL
}

func get(url string, client *tls.Config) error {
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: client}}
	resp, err := c.Get(url)
	if err == nil {
		_ = resp.Body.Close()
	}
	return err
}

func TestTLS13Only(t *testing.T) {
	f := testcert.New(t)
	cfg, err := tlsconf.Build(f.ServerCert, f.ServerKey, "")
	if err != nil {
		t.Fatal(err)
	}
	url := serve(t, cfg)
	if err := get(url, &tls.Config{RootCAs: f.Pool, MinVersion: tls.VersionTLS13}); err != nil {
		t.Fatalf("TLS 1.3 client refused: %v", err)
	}
	old := &tls.Config{RootCAs: f.Pool, MaxVersion: tls.VersionTLS12} // #nosec G402 -- proves the server refuses TLS 1.2
	if err := get(url, old); err == nil {
		t.Fatal("TLS 1.2 client accepted")
	}
}

// TestMutualTLS: with a client CA, only clients holding a certificate from
// it (e.g. the reverse proxy) can connect.
func TestMutualTLS(t *testing.T) {
	f := testcert.New(t)
	cfg, err := tlsconf.Build(f.ServerCert, f.ServerKey, f.CA)
	if err != nil {
		t.Fatal(err)
	}
	url := serve(t, cfg)
	if err := get(url, &tls.Config{RootCAs: f.Pool, MinVersion: tls.VersionTLS13}); err == nil {
		t.Fatal("client without certificate accepted")
	}
	pair, err := tls.LoadX509KeyPair(f.ClientCert, f.ClientKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := get(url, &tls.Config{RootCAs: f.Pool, MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}}); err != nil {
		t.Fatalf("client with certificate refused: %v", err)
	}
	other := testcert.New(t)
	foreign, _ := tls.LoadX509KeyPair(other.ClientCert, other.ClientKey)
	if err := get(url, &tls.Config{RootCAs: f.Pool, MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{foreign}}); err == nil {
		t.Fatal("client certificate from another CA accepted")
	}
}

func TestBuildErrors(t *testing.T) {
	f := testcert.New(t)
	if _, err := tlsconf.Build(filepath.Join(t.TempDir(), "none"), f.ServerKey, ""); err == nil {
		t.Error("missing certificate accepted")
	}
	empty := filepath.Join(t.TempDir(), "empty.pem")
	_ = os.WriteFile(empty, []byte("not a certificate"), 0o600)
	if _, err := tlsconf.Build(f.ServerCert, f.ServerKey, empty); !errors.Is(err, tlsconf.ErrNoCA) {
		t.Errorf("client CA without certificates: %v", err)
	}
}
