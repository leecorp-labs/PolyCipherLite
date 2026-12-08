package web_test

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/internal/unsealx"
)

// vector is a login message sealed by the Go client code for a fixed server
// key; testdata/exchange.test.mjs checks that the browser code (exchange.js)
// derives the same key and opens it, so both sides speak one protocol.
type vector struct {
	ServerPrivate string `json:"server_private"`
	ServerPublic  string `json:"server_public"`
	User          string `json:"user"`
	Passphrase    string `json:"passphrase"`
	ID            string `json:"id"`
	PublicKey     string `json:"public_key"`
	Nonce         string `json:"nonce"`
	Ciphertext    string `json:"ciphertext"`
}

const vectorFile = "testdata/vector.json"

var b64 = base64.StdEncoding

func serverKey(t *testing.T) *ecdh.PrivateKey {
	t.Helper()
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	k, err := ecdh.X25519().NewPrivateKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// TestVector opens the stored vector with the Go server code. With
// PCLITE_WRITE_VECTOR=1 it writes a new one first.
func TestVector(t *testing.T) {
	priv := serverKey(t)
	if os.Getenv("PCLITE_WRITE_VECTOR") == "1" {
		writeVector(t, priv)
	}
	raw, err := os.ReadFile(vectorFile)
	if err != nil {
		t.Fatal(err)
	}
	var v vector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	pub, _ := b64.DecodeString(v.PublicKey)
	nonce, _ := b64.DecodeString(v.Nonce)
	ct, _ := b64.DecodeString(v.Ciphertext)
	pass, err := unsealx.OpenFor(priv, unsealx.Message{ID: v.ID, PublicKey: pub, Nonce: nonce, Ciphertext: ct}, unsealx.LoginInfo, v.User)
	if err != nil || string(pass) != v.Passphrase {
		t.Fatalf("Go cannot open the vector: %q %v", pass, err)
	}
}

func writeVector(t *testing.T, priv *ecdh.PrivateKey) {
	t.Helper()
	// #nosec G101 -- fixed test key and passphrase of the vector, never used outside tests
	v := vector{ServerPrivate: b64.EncodeToString(priv.Bytes()), ServerPublic: b64.EncodeToString(priv.PublicKey().Bytes()),
		User: "alice", Passphrase: "senha de teste ✓", ID: "test-exchange-id"}
	m, err := unsealx.SealFor(priv.PublicKey().Bytes(), v.ID, unsealx.LoginInfo, v.User, []byte(v.Passphrase))
	if err != nil {
		t.Fatal(err)
	}
	v.PublicKey, v.Nonce, v.Ciphertext = b64.EncodeToString(m.PublicKey), b64.EncodeToString(m.Nonce), b64.EncodeToString(m.Ciphertext)
	out, _ := json.MarshalIndent(v, "", "  ")
	if err := os.WriteFile(vectorFile, append(out, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}
