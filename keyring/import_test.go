package keyring_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/keyring"
)

// TestImportCopiesPurposes: imported purposes keep every key version and
// the active one, survive the source being wiped, and are audited.
func TestImportCopiesPurposes(t *testing.T) {
	src := keyring.New(fast)
	mustRotate(t, src, "column:notes.body")
	mustRotate(t, src, "column:notes.body")
	var events []keyring.Event
	dst := keyring.New(fast, keyring.WithObserver(func(e keyring.Event) { events = append(events, e) }))
	mustRotate(t, dst, "file:main")
	events = nil
	if err := dst.Import(src, []string{"column:notes.body"}); err != nil {
		t.Fatal(err)
	}
	want, _ := src.Active("column:notes.body")
	wantBytes := append([]byte(nil), want.Bytes()...)
	src.Wipe()
	got, err := dst.Active("column:notes.body")
	if err != nil || got.ID() != 2 || !bytes.Equal(got.Bytes(), wantBytes) {
		t.Fatalf("active after import: id=%d err=%v", got.ID(), err)
	}
	if _, err := dst.Lookup("column:notes.body", 1); err != nil {
		t.Fatalf("old key not imported: %v", err)
	}
	if p := dst.Purposes(); !slices.Equal(p, []string{"column:notes.body", "file:main"}) {
		t.Fatalf("purposes = %v", p)
	}
	if len(events) != 1 || events[0].Kind != keyring.EventImport || events[0].Err != nil {
		t.Fatalf("events = %+v", events)
	}
}

// TestImportRefusals: an existing or unknown purpose changes nothing.
func TestImportRefusals(t *testing.T) {
	src := keyring.New(fast)
	mustRotate(t, src, "column:a.x")
	mustRotate(t, src, "column:a.y")
	dst := keyring.New(fast)
	mustRotate(t, dst, "column:a.y")
	if err := dst.Import(src, []string{"column:a.x", "column:a.y"}); !errors.Is(err, keyring.ErrPurposeExists) {
		t.Fatalf("existing purpose: %v", err)
	}
	if err := dst.Import(src, []string{"column:a.z"}); !errors.Is(err, keyring.ErrUnknownPurpose) {
		t.Fatalf("unknown purpose: %v", err)
	}
	if err := dst.Import(dst, []string{"column:a.y"}); !errors.Is(err, keyring.ErrPurposeExists) {
		t.Fatalf("self import: %v", err)
	}
	if p := dst.Purposes(); !slices.Equal(p, []string{"column:a.y"}) {
		t.Fatalf("refused import changed the keyring: %v", p)
	}
}

// TestMergeAddsNewerKeys: Merge brings new purposes whole and new key ids of
// held purposes, with the newest active; a conflicting key id changes nothing.
func TestMergeAddsNewerKeys(t *testing.T) {
	server := keyring.New(fast)
	mustRotate(t, server, "column:a.x")
	session, _ := server.Share([]string{"column:a.x"}, fast)
	mustRotate(t, server, "column:a.x") // key 2, after the share
	mustRotate(t, server, "column:b.y")
	if err := session.Merge(server, []string{"column:a.x", "column:b.y"}); err != nil {
		t.Fatal(err)
	}
	if id, err := session.ActiveID("column:a.x"); err != nil || id != 2 {
		t.Fatalf("active after merge: %d %v", id, err)
	}
	if _, err := session.Lookup("column:a.x", 1); err != nil {
		t.Fatalf("old key lost: %v", err)
	}
	if _, err := session.ActiveID("column:b.y"); err != nil {
		t.Fatalf("new purpose not merged: %v", err)
	}
	other := keyring.New(fast)
	mustRotate(t, other, "column:a.x") // id 1, other material
	if err := session.Merge(other, []string{"column:a.x"}); !errors.Is(err, keyring.ErrKeyConflict) {
		t.Fatalf("conflict: %v", err)
	}
	if id, _ := session.ActiveID("column:a.x"); id != 2 {
		t.Fatalf("refused merge changed the keyring: %d", id)
	}
}

// TestKeyDates: Rotate dates each key; the dates survive sealing, Share and
// Merge; OlderThan lists purposes whose active key is old or undated.
func TestKeyDates(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	clock := keyring.WithClock(func() time.Time { return now })
	r := keyring.New(fast, clock)
	mustRotate(t, r, "column:a.x")
	now = now.Add(40 * 24 * time.Hour)
	mustRotate(t, r, "column:b.y")
	w, _ := keyring.NewKeyWrapper(make([]byte, 32))
	sealed, err := r.Seal(w)
	if err != nil {
		t.Fatal(err)
	}
	back, err := keyring.Open(sealed, w, clock)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := back.Active("column:a.x")
	if !k.Created().Equal(time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)) {
		t.Fatalf("date after sealing: %s", k.Created())
	}
	if got := back.OlderThan(30 * 24 * time.Hour); !slices.Equal(got, []string{"column:a.x"}) {
		t.Fatalf("older than 30 days: %v", got)
	}
	shared, _ := back.Share([]string{"column:b.y"}, clock)
	if k, _ := shared.Active("column:b.y"); !k.Created().Equal(now) {
		t.Fatalf("date after Share: %s", k.Created())
	}
	other := keyring.New(fast, clock)
	if err := other.Merge(back, []string{"column:a.x"}); err != nil {
		t.Fatal(err)
	}
	if k, _ := other.Active("column:a.x"); k.Created().IsZero() {
		t.Fatal("date lost by Merge")
	}
}
