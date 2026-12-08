package codec_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/codec"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
)

func newTable(t *testing.T, r *keyring.Keyring, name string) *codec.Table {
	t.Helper()
	if _, err := r.Rotate(codec.TablePurpose(name)); err != nil {
		t.Fatal(err)
	}
	tbl, err := codec.NewTable(r, name)
	if err != nil {
		t.Fatal(err)
	}
	return tbl
}

func tableColumn(t *testing.T, tbl *codec.Table, name string) *codec.Column {
	t.Helper()
	c, err := tbl.Column(name)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestTableColumnsRoundTrip(t *testing.T) {
	tbl := newTable(t, keyring.New(), "patients")
	for _, name := range []string{"name", "diagnosis", "notes"} {
		c := tableColumn(t, tbl, name)
		sealed := mustEncrypt(t, c, []byte("value of "+name), []byte("7"))
		got, err := c.Decrypt(sealed, []byte("7"))
		if err != nil || string(got) != "value of "+name {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// TestTableColumnsAreSeparated: the columns share one key, so only the
// associated data keeps them apart; moving a value between them must fail.
func TestTableColumnsAreSeparated(t *testing.T) {
	r := keyring.New()
	tbl := newTable(t, r, "patients")
	name, diagnosis := tableColumn(t, tbl, "name"), tableColumn(t, tbl, "diagnosis")
	sealed := mustEncrypt(t, name, []byte("Alice"), []byte("7"))
	if _, err := diagnosis.Decrypt(sealed, []byte("7")); !errors.Is(err, codec.ErrTampered) {
		t.Fatalf("value moved between columns: %v", err)
	}

	// Field boundaries: (column "ab", row "c") must differ from (column "a", row "bc").
	ab, a := tableColumn(t, tbl, "ab"), tableColumn(t, tbl, "a")
	if _, err := a.Decrypt(mustEncrypt(t, ab, []byte("v"), []byte("c")), []byte("bc")); !errors.Is(err, codec.ErrTampered) {
		t.Fatalf("length-prefixed fields collided: %v", err)
	}

	// Same names under a per-column key or another table do not open it.
	if _, err := newColumn(t, r, "patients", "name").Decrypt(sealed, []byte("7")); !errors.Is(err, codec.ErrTampered) {
		t.Fatalf("per-column key opened a table value: %v", err)
	}
	other := tableColumn(t, newTable(t, r, "staff"), "name")
	if _, err := other.Decrypt(sealed, []byte("7")); !errors.Is(err, codec.ErrTampered) {
		t.Fatalf("other table opened the value: %v", err)
	}
}

func TestTableBlindIndexPerColumn(t *testing.T) {
	tbl := newTable(t, keyring.New(), "patients")
	name, alias := tableColumn(t, tbl, "name"), tableColumn(t, tbl, "alias")
	a, _ := name.BlindIndex([]byte("Alice"))
	b, _ := alias.BlindIndex([]byte("Alice"))
	again, _ := name.BlindIndex([]byte("Alice"))
	if bytes.Equal(a, b) || !bytes.Equal(a, again) {
		t.Fatal("blind index must be deterministic per column and differ between columns")
	}
}

// TestTableRotationCoversAllColumns: one Rotate moves every column of the
// table to the new key; old values still decrypt.
func TestTableRotationCoversAllColumns(t *testing.T) {
	r := keyring.New()
	tbl := newTable(t, r, "patients")
	name, notes := tableColumn(t, tbl, "name"), tableColumn(t, tbl, "notes")
	oldName := mustEncrypt(t, name, []byte("Alice"), []byte("7"))
	if _, err := r.Rotate(codec.TablePurpose("patients")); err != nil {
		t.Fatal(err)
	}
	for _, c := range []*codec.Column{name, notes} {
		if id, _ := codec.KeyID(mustEncrypt(t, c, []byte("x"), []byte("7"))); id != 2 {
			t.Fatalf("column uses key %d after the table rotation; want 2", id)
		}
	}
	if got, err := name.Decrypt(oldName, []byte("7")); err != nil || string(got) != "Alice" {
		t.Fatalf("old value: %v", err)
	}
}

func TestNewTableErrors(t *testing.T) {
	r := keyring.New()
	if _, err := codec.NewTable(r, "patients"); !errors.Is(err, keyring.ErrUnknownPurpose) {
		t.Errorf("missing key: %v", err)
	}
	if _, err := codec.NewTable(nil, "patients"); err == nil {
		t.Error("nil keyring accepted")
	}
	if _, err := newTable(t, r, "patients").Column(""); err == nil {
		t.Error("empty column name accepted")
	}
}
