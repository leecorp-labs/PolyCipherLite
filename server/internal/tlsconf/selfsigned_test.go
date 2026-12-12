package tlsconf_test

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/tlsconf"
)

// TestSelfSigned: without files, a 900-day certificate for the given hosts
// is made, with a private key file only its owner reads, and serves TLS 1.3.
func TestSelfSigned(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tls")
	cert, key := filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key")
	now := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	created, sum, err := tlsconf.EnsureSelfSigned(cert, key, []string{"localhost", "pclited.lan", "127.0.0.1"}, now)
	if err != nil || !created || len(sum) != 64 {
		t.Fatalf("created %t %q %v", created, sum, err)
	}
	if info, _ := os.Stat(key); info.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %v", info.Mode().Perm())
	}
	c := parseCert(t, cert)
	if days := c.NotAfter.Sub(now).Hours() / 24; days != tlsconf.SelfSignedDays {
		t.Fatalf("valid for %.0f days", days)
	}
	if !slices.Equal(c.DNSNames, []string{"localhost", "pclited.lan"}) || len(c.IPAddresses) != 1 {
		t.Fatalf("names %v %v", c.DNSNames, c.IPAddresses)
	}
	cfg, err := tlsconf.Build(cert, key, "")
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(c)
	if err := get(serve(t, cfg), &tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS13}); err != nil {
		t.Fatal(err)
	}
}

func parseCert(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	raw, _ := os.ReadFile(path)
	block, _ := pem.Decode(raw)
	if block == nil {
		t.Fatal("no certificate")
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestSelfSignedKeepsFiles: an existing pair is used as it is, and half a
// pair is refused, never completed.
func TestSelfSignedKeepsFiles(t *testing.T) {
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key")
	if _, _, err := tlsconf.EnsureSelfSigned(cert, key, []string{"localhost"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(cert)
	if created, _, err := tlsconf.EnsureSelfSigned(cert, key, []string{"localhost"}, time.Now()); err != nil || created {
		t.Fatalf("existing pair: created %t %v", created, err)
	}
	if after, _ := os.ReadFile(cert); string(after) != string(before) {
		t.Fatal("existing certificate replaced")
	}
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tlsconf.EnsureSelfSigned(cert, key, []string{"localhost"}, time.Now()); !errors.Is(err, tlsconf.ErrHalfPair) {
		t.Fatalf("half a pair: %v", err)
	}
	if _, err := os.Stat(key); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("half a pair was completed")
	}
}
