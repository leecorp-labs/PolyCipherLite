package scenario_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/audit"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/extract"
)

// TestExtract (ARCHITECTURE D46): with the keyring passphrase and an
// administrator's name and passphrase, every value of every database comes
// out in clear, tables created at run time and blind links included;
// missing any of the three, an obvious name or a used folder, nothing does.
func TestExtract(t *testing.T) {
	s := seeded(t)
	s.addUser(t, "chief", "users", "users:read,admin")
	chief := s.login(t, "chief")
	s.expect(t, req{"POST", "/v1/tables", chief, `{` + patientsTable + `}`}, 201, "")
	s.expect(t, req{"POST", "/v1/tables/patients/rows", chief, `{"id":"p1","name":"Ana","diagnosis":"flu","ward":"3"}`}, 201, "")
	s.expect(t, req{"POST", "/v1/databases", chief, `{"name":"sales"}`}, 201, "")
	s.expect(t, req{"POST", "/v1/db/sales/tables", chief, `{"name":"orders","row_key":"id","columns":[{"name":"total","encrypted":true}]}`}, 201, "")
	s.expect(t, req{"POST", "/v1/db/sales/tables/orders/rows", chief, `{"id":"o1","total":42}`}, 201, "")
	s.close() // the server stopped

	var log bytes.Buffer
	run := func(user, pass, keyringPass, out string) (extract.Report, error) {
		return extract.Run(context.Background(), s.cfg, s.users, extract.Request{Admin: user, AdminPass: []byte(pass),
			KeyringPass: []byte(keyringPass), Out: out}, audit.New(&log))
	}
	out := filepath.Join(s.dir, "extract")
	for _, bad := range [][3]string{
		{"chief", "chief passphrase 0001", "wrong keyring passphrase"},
		{"chief", "wrong passphrase", serverPass},
		{"alice", "alice passphrase 0001", serverPass}, // not an administrator
		{"nobody", "chief passphrase 0001", serverPass},
	} {
		if _, err := run(bad[0], bad[1], bad[2], out); !errors.Is(err, extract.ErrRefused) {
			t.Errorf("%v: %v", bad, err)
		}
	}
	if _, err := run("admin", "x", serverPass, out); !errors.Is(err, extract.ErrObviousName) {
		t.Errorf("an administrator called admin: %v", err)
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("a refused extraction wrote files")
	}

	rep, err := run("chief", "chief passphrase 0001", serverPass, out)
	if err != nil || len(rep.Tables) != 4 {
		t.Fatalf("extract: %+v %v", rep, err)
	}
	for file, want := range map[string]string{
		"main/users.jsonl":    `"email":"ana@example.com"`,
		"main/notes.jsonl":    `"body":"segredo da nota"`,
		"main/patients.jsonl": `"diagnosis":"flu"`,
		"sales/orders.jsonl":  `"total":42`,
	} {
		data, err := os.ReadFile(filepath.Join(out, file))
		if err != nil || !strings.Contains(string(data), want) {
			t.Errorf("%s: %q %v", file, data, err)
		}
	}
	var manifest extract.Report
	data, _ := os.ReadFile(filepath.Join(out, "manifest.json"))
	if err := json.Unmarshal(data, &manifest); err != nil || manifest.By != "chief" {
		t.Errorf("manifest: %s %v", data, err)
	}
	if info, err := os.Stat(filepath.Join(out, "main", "users.jsonl")); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("file mode: %v %v", info, err)
	}
	if _, err := run("chief", "chief passphrase 0001", serverPass, out); !errors.Is(err, extract.ErrOutput) {
		t.Errorf("over a used folder: %v", err)
	}
	if n := strings.Count(log.String(), `"event":"extract"`); n != 7 || !strings.Contains(log.String(), `"severity":"insecure"`) {
		t.Errorf("audit: %d records\n%s", n, log.String())
	}
}
