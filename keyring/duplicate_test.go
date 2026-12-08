package keyring_test

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sync"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/keyring"
	"golang.org/x/crypto/chacha20poly1305"
)

// TestRotateNeverRepeats: many rotations of one purpose give unique ids and
// unique key material, and old ids keep resolving to their own key.
func TestRotateNeverRepeats(t *testing.T) {
	r := keyring.New()
	seen := map[string]uint32{}
	for i := uint32(1); i <= 1000; i++ {
		k := mustRotate(t, r, "file:main")
		if k.ID() != i {
			t.Fatalf("rotation %d got id %d", i, k.ID())
		}
		if prev, dup := seen[string(k.Bytes())]; dup {
			t.Fatalf("id %d repeats the material of id %d", k.ID(), prev)
		}
		seen[string(k.Bytes())] = k.ID()
	}
	for material, id := range seen {
		k, err := r.Lookup("file:main", id)
		if err != nil || string(k.Bytes()) != material {
			t.Fatalf("Lookup(%d) does not return its own key (%v)", id, err)
		}
	}
	if _, err := r.Lookup("file:main", 0); !errors.Is(err, keyring.ErrUnknownKey) {
		t.Fatalf("id 0 must not exist: %v", err)
	}
}

// TestConcurrentRotateNeverRepeatsIDs: concurrent rotations of one purpose
// never hand out the same id twice.
func TestConcurrentRotateNeverRepeatsIDs(t *testing.T) {
	r := keyring.New()
	var mu sync.Mutex
	ids := map[uint32]bool{}
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 50 {
				k, err := r.Rotate("file:main")
				if err != nil {
					t.Error(err)
					return
				}
				mu.Lock()
				if ids[k.ID()] {
					t.Errorf("id %d handed out twice", k.ID())
				}
				ids[k.ID()] = true
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if len(ids) != 800 {
		t.Fatalf("got %d distinct ids; want 800", len(ids))
	}
}

// TestRepeatedPassphraseDoesNotRepeatKeys: the data keys are random, never
// derived from the passphrase. Two keyrings sealed with the same passphrase
// have different keys, different salts, and each opens to its own keys.
func TestRepeatedPassphraseDoesNotRepeatKeys(t *testing.T) {
	pass := []byte("same passphrase")
	a, b := keyring.New(fast), keyring.New(fast)
	ka, kb := mustRotate(t, a, "file:main"), mustRotate(t, b, "file:main")
	if bytes.Equal(ka.Bytes(), kb.Bytes()) {
		t.Fatal("same passphrase produced the same data key")
	}

	salts := map[string]bool{}
	for _, r := range []*keyring.Keyring{a, b, a, b} {
		sealed, err := r.SealWithPassphrase(pass)
		if err != nil {
			t.Fatal(err)
		}
		salt := field(t, sealed, "kek", "salt")
		if salts[salt] {
			t.Fatal("salt repeated across seals with the same passphrase")
		}
		salts[salt] = true

		opened, err := keyring.OpenWithPassphrase(sealed, pass)
		if err != nil {
			t.Fatal(err)
		}
		want := ka
		if r == b {
			want = kb
		}
		got, _ := opened.Active("file:main")
		if !bytes.Equal(got.Bytes(), want.Bytes()) {
			t.Fatal("keyring opened to keys of another keyring")
		}
	}
}

// capture is a Wrapper that records the data key it wraps, so the test can
// craft payloads in the sealed format (an attacker holding the KEK could).
type capture struct {
	keyring.Wrapper
	dataKey []byte
}

func (c *capture) Wrap(secret, aad []byte) ([]byte, error) {
	c.dataKey = append([]byte(nil), secret...)
	return c.Wrapper.Wrap(secret, aad)
}

// reseal replaces the encrypted payload of sealed (format v1, wrapper KEK).
func reseal(t *testing.T, sealed []byte, dataKey []byte, payload string) []byte {
	t.Helper()
	var env map[string]any
	if err := json.Unmarshal(sealed, &env); err != nil {
		t.Fatal(err)
	}
	wrapped, _ := base64.StdEncoding.DecodeString(env["wrapped_key"].(string))
	aad := append([]byte(`pcl-keyring|{"format":"polycipherlite-keyring","version":1,"kek":{"kind":"wrapper"}}`), wrapped...)
	aead, err := chacha20poly1305.NewX(dataKey)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, aead.NonceSize())
	_, _ = rand.Read(nonce)
	env["nonce"] = nonce
	env["ciphertext"] = aead.Seal(nil, nonce, []byte(payload), aad)
	out, _ := json.Marshal(env)
	return out
}

// TestCraftedPayloadValidation: payloads that Rotate never produces are
// rejected after decryption, duplicate key material included.
func TestCraftedPayloadValidation(t *testing.T) {
	c := &capture{Wrapper: newWrapper(t)}
	sealed, err := sample(t).Seal(c)
	if err != nil {
		t.Fatal(err)
	}
	k1 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	k2 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32))
	short := base64.StdEncoding.EncodeToString([]byte("short"))

	if _, err := keyring.Open(reseal(t, sealed, c.dataKey,
		`{"purposes":{"file:main":{"active":2,"keys":{"1":"`+k1+`","2":"`+k2+`"}}}}`), c); err != nil {
		t.Fatalf("a valid crafted payload must open (test harness check): %v", err)
	}
	cases := map[string]string{
		"same key under two ids":    `{"purposes":{"file:main":{"active":2,"keys":{"1":"` + k1 + `","2":"` + k1 + `"}}}}`,
		"same key in two purposes":  `{"purposes":{"file:main":{"active":1,"keys":{"1":"` + k1 + `"}},"file:other":{"active":1,"keys":{"1":"` + k1 + `"}}}}`,
		"active id missing":         `{"purposes":{"file:main":{"active":3,"keys":{"1":"` + k1 + `"}}}}`,
		"id above active":           `{"purposes":{"file:main":{"active":1,"keys":{"1":"` + k1 + `","2":"` + k2 + `"}}}}`,
		"id zero":                   `{"purposes":{"file:main":{"active":0,"keys":{"0":"` + k1 + `"}}}}`,
		"key of wrong size":         `{"purposes":{"file:main":{"active":1,"keys":{"1":"` + short + `"}}}}`,
		"invalid purpose name":      `{"purposes":{"File Main":{"active":1,"keys":{"1":"` + k1 + `"}}}}`,
		"payload is not a key list": `[]`,
	}
	for name, payload := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := keyring.Open(reseal(t, sealed, c.dataKey, payload), c); !errors.Is(err, keyring.ErrFormat) {
				t.Fatalf("err = %v; want ErrFormat", err)
			}
		})
	}
}

// field returns a string field of the sealed JSON, optionally nested.
func field(t *testing.T, sealed []byte, path ...string) string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(sealed, &m); err != nil {
		t.Fatal(err)
	}
	for _, p := range path[:len(path)-1] {
		m = m[p].(map[string]any)
	}
	return m[path[len(path)-1]].(string)
}
