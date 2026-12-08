package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/config"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/gate"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/instance"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/state"
)

func TestSealedAtStart(t *testing.T) {
	dir := t.TempDir()
	kr := filepath.Join(dir, "server.keyring")
	if sealedAtStart(config.Config{KeyringFile: kr, PassphraseFile: "p"}) {
		t.Error("file mode without marker started sealed")
	}
	if !sealedAtStart(config.Config{KeyringFile: kr}) {
		t.Error("no passphrase file must start sealed")
	}
	if !sealedAtStart(config.Config{KeyringFile: kr, PassphraseFile: "p", Seal: true}) {
		t.Error("PCLITE_SEAL=on must start sealed")
	}
	if err := os.WriteFile(serverkeys.MarkerFile(kr), []byte("sealed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !sealedAtStart(config.Config{KeyringFile: kr, PassphraseFile: "p"}) {
		t.Error("an enabled seal must win over the passphrase file and the configuration")
	}
}

// TestOpenFromFileStaysSealed: a keyring with the seal enabled does not stop
// the server; it stays sealed and waits for the typed passphrase.
func TestOpenFromFileStaysSealed(t *testing.T) {
	g := gate.New(func(context.Context, []byte) (*state.Runtime, error) { return nil, instance.ErrSealedKeyring }, nil, nil)
	if err := openFromFile(context.Background(), g, false); err != nil || g.Current() != nil {
		t.Fatalf("sealed keyring: %v", err)
	}
	if err := openFromFile(context.Background(), g, true); err != nil {
		t.Fatalf("sealed mode: %v", err)
	}
}
