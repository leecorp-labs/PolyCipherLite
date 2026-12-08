package keyring_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/keyring"
)

// shareSetup shares the email purpose (two key versions) of an admin keyring
// that also holds a salary purpose, and returns both keyrings and the
// admin's events emitted by the share.
func shareSetup(t *testing.T) (admin, user *keyring.Keyring, events []keyring.Event) {
	t.Helper()
	admin = keyring.New(fast, keyring.WithObserver(func(e keyring.Event) { events = append(events, e) }))
	mustRotate(t, admin, "column:users.email")
	mustRotate(t, admin, "column:users.email")
	mustRotate(t, admin, "column:users.salary")
	events = nil
	user, err := admin.Share([]string{"column:users.email"}, fast)
	if err != nil {
		t.Fatal(err)
	}
	return admin, user, events
}

// TestShareCopiesOnlyGrantedPurposes: a user's keyring holds exactly the
// shared purposes, with every key version, and the share is audited.
func TestShareCopiesOnlyGrantedPurposes(t *testing.T) {
	admin, user, events := shareSetup(t)
	if got := user.Purposes(); !slices.Equal(got, []string{"column:users.email"}) {
		t.Fatalf("user purposes = %v", got)
	}
	for id := uint32(1); id <= 2; id++ {
		a, _ := admin.Lookup("column:users.email", id)
		u, err := user.Lookup("column:users.email", id)
		if err != nil || !bytes.Equal(a.Bytes(), u.Bytes()) {
			t.Fatalf("key %d not shared: %v", id, err)
		}
	}
	if len(events) != 1 || events[0].Kind != keyring.EventShare || events[0].Purpose != "column:users.email" {
		t.Fatalf("share not audited: %+v", events)
	}
}

// TestSharedKeyringSealsForItsUser: the shared keyring has no other purpose
// and can be sealed under the user's own passphrase.
func TestSharedKeyringSealsForItsUser(t *testing.T) {
	_, user, _ := shareSetup(t)
	if _, err := user.Active("column:users.salary"); !errors.Is(err, keyring.ErrUnknownPurpose) {
		t.Fatalf("ungranted purpose present: %v", err)
	}
	sealed, err := user.SealWithPassphrase([]byte("user passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keyring.OpenWithPassphrase(sealed, []byte("user passphrase")); err != nil {
		t.Fatal(err)
	}
}

// TestSharedCopyIsIndependent: rotating the admin keyring later does not
// reach the user's copy (revocation = rotate and re-encrypt).
func TestSharedCopyIsIndependent(t *testing.T) {
	admin := keyring.New()
	mustRotate(t, admin, "file:app")
	user, err := admin.Share([]string{"file:app"})
	if err != nil {
		t.Fatal(err)
	}
	mustRotate(t, admin, "file:app")
	if id, _ := user.ActiveID("file:app"); id != 1 {
		t.Fatalf("user copy followed the admin rotation: active %d", id)
	}
	admin.Wipe()
	if _, err := user.Active("file:app"); err != nil {
		t.Fatalf("wiping the admin keyring affected the copy: %v", err)
	}
}

func TestShareUnknownPurposeFails(t *testing.T) {
	var events []keyring.Event
	admin := keyring.New(keyring.WithObserver(func(e keyring.Event) { events = append(events, e) }))
	mustRotate(t, admin, "file:app")
	events = nil
	if _, err := admin.Share([]string{"file:app", "file:other"}); !errors.Is(err, keyring.ErrUnknownPurpose) {
		t.Fatalf("err = %v", err)
	}
	last := events[len(events)-1]
	if last.Kind != keyring.EventShare || !errors.Is(last.Err, keyring.ErrUnknownPurpose) {
		t.Fatalf("refusal not audited: %+v", events)
	}
}
