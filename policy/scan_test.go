package policy_test

import (
	"fmt"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/policy"
)

// TestScan (ARCHITECTURE D46): every row comes back, over several batches,
// with encrypted values decrypted; values the keyring cannot open, or that
// were damaged, are named instead of stopping the scan.
func TestScan(t *testing.T) {
	db := sqlDB(t)
	ring := adminKeyring(t)
	d := newDB(t, db, usersPolicy, ring)
	const rows = 1203 // more than two batches
	for i := range rows {
		if _, err := d.Insert(ctx, "users", policy.Row{"id": fmt.Sprint(i), "email": fmt.Sprintf("u%d@example.com", i), "salary": int64(i), "nickname": "n"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.ExecContext(ctx, `UPDATE users SET salary = x'00112233' WHERE id = '7'`); err != nil {
		t.Fatal(err)
	}
	seen, bad := 0, map[string][]string{}
	err := d.Scan(ctx, "users", func(r policy.Row, unreadable []string) error {
		seen++
		if len(unreadable) > 0 {
			bad[fmt.Sprint(r["id"])] = unreadable
		}
		if r["id"] == "42" && (r["email"] != "u42@example.com" || r["salary"] != int64(42)) {
			t.Errorf("row 42: %v", r)
		}
		return nil
	})
	if err != nil || seen != rows || fmt.Sprint(bad) != "map[7:[salary]]" {
		t.Fatalf("scan: %d rows, unreadable %v, %v", seen, bad, err)
	}

	emailOnly, _ := ring.Share([]string{"column:users.email"})
	limited := newDB(t, db, usersPolicy, emailOnly)
	_ = limited.Scan(ctx, "users", func(r policy.Row, unreadable []string) error {
		if fmt.Sprint(unreadable) != "[salary]" || r["email"] == nil {
			t.Fatalf("without the salary key: %v %v", r, unreadable)
		}
		return nil
	})
}
