package keyring_test

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/keyring"
)

func newWrapper(t *testing.T) keyring.Wrapper {
	t.Helper()
	kek := make([]byte, keyring.KeySize)
	if _, err := rand.Read(kek); err != nil {
		t.Fatal(err)
	}
	w, err := keyring.NewKeyWrapper(kek)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// sample returns a keyring with two purposes, one of them rotated twice.
func sample(t *testing.T) *keyring.Keyring {
	t.Helper()
	r := keyring.New(fast)
	mustRotate(t, r, "file:main")
	mustRotate(t, r, "column:users.email")
	mustRotate(t, r, "column:users.email")
	return r
}

func assertSameKeys(t *testing.T, want, got *keyring.Keyring) {
	t.Helper()
	for _, p := range want.Purposes() {
		wa, _ := want.Active(p)
		ga, err := got.Active(p)
		if err != nil || ga.ID() != wa.ID() || !bytes.Equal(ga.Bytes(), wa.Bytes()) {
			t.Fatalf("purpose %q: active key differs (%v)", p, err)
		}
		for id := uint32(1); id <= wa.ID(); id++ {
			wk, _ := want.Lookup(p, id)
			gk, err := got.Lookup(p, id)
			if err != nil || !bytes.Equal(gk.Bytes(), wk.Bytes()) {
				t.Fatalf("purpose %q id %d differs (%v)", p, id, err)
			}
		}
	}
}

func TestSealOpenPassphrase(t *testing.T) {
	r := sample(t)
	sealed, err := r.SealWithPassphrase([]byte("correct horse battery staple"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := keyring.OpenWithPassphrase(sealed, []byte("correct horse battery staple"))
	if err != nil {
		t.Fatal(err)
	}
	assertSameKeys(t, r, got)
}

func TestSealOpenWrapper(t *testing.T) {
	r := sample(t)
	w := newWrapper(t)
	sealed, err := r.Seal(w)
	if err != nil {
		t.Fatal(err)
	}
	got, err := keyring.Open(sealed, w)
	if err != nil {
		t.Fatal(err)
	}
	assertSameKeys(t, r, got)
	if _, err := keyring.Open(sealed, newWrapper(t)); !errors.Is(err, keyring.ErrWrongKey) {
		t.Fatalf("other KEK: %v; want ErrWrongKey", err)
	}
}

func TestSealedHasNoKeyMaterial(t *testing.T) {
	r := sample(t)
	sealed, err := r.SealWithPassphrase([]byte("pass"))
	if err != nil {
		t.Fatal(err)
	}
	k, _ := r.Active("file:main")
	encoded := base64.StdEncoding.EncodeToString(k.Bytes())
	if bytes.Contains(sealed, k.Bytes()) || bytes.Contains(sealed, []byte(encoded)) ||
		bytes.Contains(sealed, []byte("column:users.email")) {
		t.Fatal("sealed keyring exposes key material or purpose names")
	}
}

func TestSealIsRandomized(t *testing.T) {
	r := sample(t)
	a, _ := r.SealWithPassphrase([]byte("pass"))
	b, _ := r.SealWithPassphrase([]byte("pass"))
	if bytes.Equal(a, b) {
		t.Fatal("two seals of the same keyring must differ (salt, data key, nonce)")
	}
}

func TestWrongPassphrase(t *testing.T) {
	sealed, _ := sample(t).SealWithPassphrase([]byte("right"))
	var events []keyring.Event
	_, err := keyring.OpenWithPassphrase(sealed, []byte("wrong"), keyring.WithObserver(func(e keyring.Event) {
		events = append(events, e)
	}))
	if !errors.Is(err, keyring.ErrWrongKey) {
		t.Fatalf("err = %v; want ErrWrongKey", err)
	}
	if len(events) != 1 || events[0].Kind != keyring.EventOpen || !errors.Is(events[0].Err, keyring.ErrWrongKey) {
		t.Fatalf("expected one failed open event, got %+v", events)
	}
}

func TestKEKRotation(t *testing.T) {
	r := sample(t)
	old, _ := r.SealWithPassphrase([]byte("old"))
	opened, err := keyring.OpenWithPassphrase(old, []byte("old"))
	if err != nil {
		t.Fatal(err)
	}
	resealed, err := opened.SealWithPassphrase([]byte("new"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := keyring.OpenWithPassphrase(resealed, []byte("new"))
	if err != nil {
		t.Fatal(err)
	}
	assertSameKeys(t, r, got)
	if _, err := keyring.OpenWithPassphrase(resealed, []byte("old")); !errors.Is(err, keyring.ErrWrongKey) {
		t.Fatalf("old passphrase on resealed keyring: %v", err)
	}
}

// edit decodes the sealed JSON, applies fn and encodes it again.
func edit(t *testing.T, sealed []byte, fn func(map[string]any)) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(sealed, &m); err != nil {
		t.Fatal(err)
	}
	fn(m)
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestTamperedKeyringIsRejected(t *testing.T) {
	pass := []byte("pass")
	sealed, _ := sample(t).SealWithPassphrase(pass)
	cases := map[string]struct {
		data []byte
		want error
	}{
		"flipped ciphertext byte": {flipField(t, sealed, "ciphertext"), keyring.ErrWrongKey},
		"flipped wrapped key":     {flipField(t, sealed, "wrapped_key"), keyring.ErrWrongKey},
		"changed salt":            {flipField(t, sealed, "salt"), keyring.ErrWrongKey},
		"changed argon2 cost": {edit(t, sealed, func(m map[string]any) {
			m["kek"].(map[string]any)["argon2id"].(map[string]any)["time"] = 2
		}), keyring.ErrWrongKey},
		"argon2 cost out of range": {edit(t, sealed, func(m map[string]any) {
			m["kek"].(map[string]any)["argon2id"].(map[string]any)["memory_kib"] = 1 << 30
		}), keyring.ErrFormat},
		"unknown version": {edit(t, sealed, func(m map[string]any) { m["version"] = 2 }), keyring.ErrFormat},
		"unknown field":   {edit(t, sealed, func(m map[string]any) { m["extra"] = 1 }), keyring.ErrFormat},
		"not json":        {[]byte("garbage"), keyring.ErrFormat},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := keyring.OpenWithPassphrase(c.data, pass); !errors.Is(err, c.want) {
				t.Fatalf("err = %v; want %v", err, c.want)
			}
		})
	}
}

func TestKindMismatch(t *testing.T) {
	w := newWrapper(t)
	byWrapper, _ := sample(t).Seal(w)
	if _, err := keyring.OpenWithPassphrase(byWrapper, []byte("x")); !errors.Is(err, keyring.ErrFormat) {
		t.Errorf("passphrase open of wrapper keyring: %v", err)
	}
	byPass, _ := sample(t).SealWithPassphrase([]byte("x"))
	if _, err := keyring.Open(byPass, w); !errors.Is(err, keyring.ErrFormat) {
		t.Errorf("wrapper open of passphrase keyring: %v", err)
	}
}

func TestInvalidArgon2ParamsOnSeal(t *testing.T) {
	r := keyring.New(keyring.WithArgon2Params(keyring.Argon2Params{Time: 0, MemoryKiB: 1, Threads: 1}))
	if _, err := r.SealWithPassphrase([]byte("x")); !errors.Is(err, keyring.ErrFormat) {
		t.Fatalf("err = %v; want ErrFormat", err)
	}
}

func TestObserverSeesRotateAndSeal(t *testing.T) {
	var kinds []keyring.EventKind
	r := keyring.New(fast, keyring.WithObserver(func(e keyring.Event) { kinds = append(kinds, e.Kind) }))
	mustRotate(t, r, "file:main")
	if _, err := r.Rotate("BAD"); err == nil {
		t.Fatal("expected invalid purpose")
	}
	if _, err := r.SealWithPassphrase([]byte("x")); err != nil {
		t.Fatal(err)
	}
	want := []keyring.EventKind{keyring.EventRotate, keyring.EventRotate, keyring.EventSeal}
	if len(kinds) != len(want) {
		t.Fatalf("events = %v; want %v", kinds, want)
	}
	for i := range want {
		if kinds[i] != want[i] {
			t.Fatalf("events = %v; want %v", kinds, want)
		}
	}
}

// flipField flips one bit of a base64 field (top level or inside "kek").
func flipField(t *testing.T, sealed []byte, field string) []byte {
	t.Helper()
	return edit(t, sealed, func(m map[string]any) {
		target := m
		if _, ok := m[field]; !ok {
			target = m["kek"].(map[string]any)
		}
		var raw []byte
		if err := json.Unmarshal([]byte(`"`+target[field].(string)+`"`), &raw); err != nil {
			t.Fatal(err)
		}
		raw[len(raw)/2] ^= 0x01
		target[field] = raw
	})
}
