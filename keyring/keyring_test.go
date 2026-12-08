package keyring_test

import (
	"bytes"
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/keyring"
)

// fast keeps Argon2id cheap in tests; production uses DefaultArgon2Params.
var fast = keyring.WithArgon2Params(keyring.Argon2Params{Time: 1, MemoryKiB: 8 * 1024, Threads: 1})

func mustRotate(t *testing.T, r *keyring.Keyring, purpose string) keyring.Key {
	t.Helper()
	k, err := r.Rotate(purpose)
	if err != nil {
		t.Fatalf("Rotate(%q): %v", purpose, err)
	}
	return k
}

func TestRotateKeepsOldKeys(t *testing.T) {
	r := keyring.New()
	k1 := mustRotate(t, r, "column:users.email")
	k2 := mustRotate(t, r, "column:users.email")

	if k1.ID() != 1 || k2.ID() != 2 {
		t.Fatalf("ids = %d, %d; want 1, 2", k1.ID(), k2.ID())
	}
	if len(k1.Bytes()) != keyring.KeySize || bytes.Equal(k1.Bytes(), k2.Bytes()) {
		t.Fatal("keys must be 32 random bytes and differ between rotations")
	}
	active, err := r.Active("column:users.email")
	if err != nil || active.ID() != 2 {
		t.Fatalf("Active = %d, %v; want 2", active.ID(), err)
	}
	old, err := r.Lookup("column:users.email", 1)
	if err != nil || !bytes.Equal(old.Bytes(), k1.Bytes()) {
		t.Fatalf("Lookup(1) did not return the first key: %v", err)
	}
}

func TestPurposesAreIndependent(t *testing.T) {
	r := keyring.New()
	a := mustRotate(t, r, "file:main")
	b := mustRotate(t, r, "table:audit")
	if a.ID() != 1 || b.ID() != 1 || bytes.Equal(a.Bytes(), b.Bytes()) {
		t.Fatal("each purpose must start at id 1 with its own key")
	}
	if got := r.Purposes(); !slices.Equal(got, []string{"file:main", "table:audit"}) {
		t.Fatalf("Purposes = %v", got)
	}
}

func TestLookupErrors(t *testing.T) {
	r := keyring.New()
	mustRotate(t, r, "file:main")
	if _, err := r.Active("file:other"); !errors.Is(err, keyring.ErrUnknownPurpose) {
		t.Errorf("Active unknown purpose: %v", err)
	}
	if _, err := r.Lookup("file:main", 9); !errors.Is(err, keyring.ErrUnknownKey) {
		t.Errorf("Lookup unknown id: %v", err)
	}
	if _, err := r.ActiveID("file:other"); !errors.Is(err, keyring.ErrUnknownPurpose) {
		t.Errorf("ActiveID unknown purpose: %v", err)
	}
}

func TestActiveIDFollowsRotation(t *testing.T) {
	r := keyring.New()
	mustRotate(t, r, "file:main")
	k := mustRotate(t, r, "file:main")
	if id, err := r.ActiveID("file:main"); err != nil || id != k.ID() {
		t.Fatalf("ActiveID = %d, %v; want %d", id, err, k.ID())
	}
}

func TestInvalidPurpose(t *testing.T) {
	r := keyring.New()
	for _, p := range []string{"", "Upper", "a|b", "space here", string(make([]byte, 200))} {
		if _, err := r.Rotate(p); !errors.Is(err, keyring.ErrInvalidPurpose) {
			t.Errorf("Rotate(%q) = %v; want ErrInvalidPurpose", p, err)
		}
	}
}

func TestBytesReturnsCopy(t *testing.T) {
	r := keyring.New()
	k := mustRotate(t, r, "file:main")
	b := k.Bytes()
	clear(b)
	again, _ := r.Active("file:main")
	if bytes.Equal(again.Bytes(), b) {
		t.Fatal("modifying the result of Bytes changed the keyring")
	}
}

func TestDerive(t *testing.T) {
	r := keyring.New()
	k := mustRotate(t, r, "column:users.email")
	other := mustRotate(t, r, "column:users.phone")

	enc1, _ := k.Derive("encrypt", 32)
	enc2, _ := k.Derive("encrypt", 32)
	idx, _ := k.Derive("blind-index", 32)
	foreign, _ := other.Derive("encrypt", 32)
	if !bytes.Equal(enc1, enc2) {
		t.Error("Derive must be deterministic")
	}
	if bytes.Equal(enc1, idx) || bytes.Equal(enc1, foreign) || bytes.Equal(enc1, k.Bytes()) {
		t.Error("subkeys must differ per info, per key and from the key itself")
	}
}

func TestWipe(t *testing.T) {
	r := keyring.New()
	mustRotate(t, r, "file:main")
	r.Wipe()
	if _, err := r.Active("file:main"); !errors.Is(err, keyring.ErrUnknownPurpose) {
		t.Fatalf("after Wipe: %v", err)
	}
}

func TestConcurrentRotateAndSeal(t *testing.T) {
	r := keyring.New(fast)
	w := newWrapper(t)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 20 {
				if _, err := r.Rotate("file:main"); err != nil {
					t.Error(err)
				}
				if _, err := r.Seal(w); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	if k, _ := r.Active("file:main"); k.ID() != 160 {
		t.Fatalf("active id = %d; want 160", k.ID())
	}
}

func TestPurposeAcceptsUnderscore(t *testing.T) {
	if _, err := keyring.New().Rotate("column:users.first_name"); err != nil {
		t.Fatalf("underscore rejected: %v", err)
	}
}

// TestRetire: an old key goes away for good (also after sealing); the
// active key and unknown ids are refused; the event is audited.
func TestRetire(t *testing.T) {
	var events []keyring.Event
	r := keyring.New(keyring.WithObserver(func(e keyring.Event) { events = append(events, e) }))
	for range 3 {
		if _, err := r.Rotate("file:app"); err != nil {
			t.Fatal(err)
		}
	}
	refusals := []struct {
		purpose string
		id      uint32
		want    error
	}{{"file:app", 3, keyring.ErrActiveKey}, {"file:app", 9, keyring.ErrUnknownKey}, {"file:none", 1, keyring.ErrUnknownPurpose}}
	for _, c := range refusals {
		if err := r.Retire(c.purpose, c.id); !errors.Is(err, c.want) {
			t.Errorf("retire %s %d: %v", c.purpose, c.id, err)
		}
	}
	if err := r.Retire("file:app", 2); err != nil {
		t.Fatal(err)
	}
	if last := events[len(events)-1]; last.Kind != keyring.EventRetire || last.KeyID != 2 || last.Err != nil {
		t.Errorf("retire event: %+v", last)
	}
	if _, err := r.Lookup("file:app", 2); !errors.Is(err, keyring.ErrUnknownKey) {
		t.Errorf("retired key still there: %v", err)
	}
	checkRetiredAfterSeal(t, r)
}

// checkRetiredAfterSeal: a keyring with a gap in its ids seals and opens,
// without the retired key 2.
func checkRetiredAfterSeal(t *testing.T, r *keyring.Keyring) {
	t.Helper()
	sealed, err := r.SealWithPassphrase([]byte("pass"))
	if err != nil {
		t.Fatal(err)
	}
	back, err := keyring.OpenWithPassphrase(sealed, []byte("pass"))
	if err != nil {
		t.Fatalf("reopen with a gap in the ids: %v", err)
	}
	if _, err := back.Lookup("file:app", 2); !errors.Is(err, keyring.ErrUnknownKey) {
		t.Errorf("retired key back after sealing: %v", err)
	}
	if _, err := back.Lookup("file:app", 1); err != nil {
		t.Errorf("key 1: %v", err)
	}
}
