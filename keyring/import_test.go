package keyring_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"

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
