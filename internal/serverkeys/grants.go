package serverkeys

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"

	"github.com/leecorp-labs/PolyCipherLite/keyring"
)

// Roles a user can have on a table; each includes the ones before it.
const (
	RoleRead   = "read"   // get and find rows
	RoleWrite  = "write"  // insert and update rows (includes read)
	RoleDelete = "delete" // delete rows (includes write)
)

var roleRank = map[string]int{RoleRead: 1, RoleWrite: 2, RoleDelete: 3}

// Errors about grants.
var (
	ErrRole        = errors.New("serverkeys: unknown role")
	ErrGrantsMAC   = errors.New("serverkeys: grants file altered or not issued by this server")
	ErrGrantsShape = errors.New("serverkeys: invalid grants file")
)

const grantsLabel = "pclited/grants-mac"

// Grants are the table roles of one user. What the user can decrypt is
// decided separately (Decrypt), and delivered as keys in the user's
// envelope (ARCHITECTURE D37).
type Grants struct {
	User   string            `json:"user"`
	Tables map[string]string `json:"tables"` // table → role
	// SQL opens the read-only SQL console, limited to the tables with read.
	SQL bool `json:"sql,omitempty"`
	// ID is the access id of this user in this instance (ARCHITECTURE D29):
	// revoking it blocks the user without rotating keys. A user created
	// again gets a new id. Empty in grants files made before it existed.
	ID string `json:"id,omitempty"`
	// QueryAdmin creates, changes and deletes named queries, and runs them
	// all (ARCHITECTURE D33); Queries are the named queries the user may run,
	// "<name>" in the main database and "<db>.<name>" in the others.
	QueryAdmin bool     `json:"query_admin,omitempty"`
	Queries    []string `json:"queries,omitempty"`
	// Admin administers the instance (ARCHITECTURE D35, D36): creates
	// tables and users, changes grants, unblocks and revokes.
	Admin bool `json:"admin,omitempty"`
	// CreateTables lets the user create tables; the creator gets the
	// delete role and the keys of each table it creates (D37).
	CreateTables bool `json:"create_tables,omitempty"`
	// Decrypt are the encrypted columns the user may open: "<table>" for
	// all of a table's, "<table>:<column>" for one ("<db>.<table>" outside
	// the main database). Their keys go in the user's envelope.
	Decrypt []string `json:"decrypt,omitempty"`
	// Roles are the groups the user belongs to (ARCHITECTURE D45): their
	// tables, columns and queries add to the ones above. Only the server
	// knows what each role gives; the grants file names them.
	Roles []string `json:"roles,omitempty"`
	// PublicKey is the X25519 public key of the user keyring, which the
	// envelope is sealed to. Empty for users made before D37 until their
	// next login.
	PublicKey []byte `json:"public_key,omitempty"`
}

// CanDecrypt reports whether the grants let the user open the encrypted
// columns of table.
func (g Grants) CanDecrypt(table string) bool {
	for _, t := range g.Decrypt {
		if t == table {
			return true
		}
	}
	return false
}

// CanRun reports whether the grants allow running the named query key.
func (g Grants) CanRun(key string) bool {
	if g.QueryAdmin {
		return true
	}
	for _, q := range g.Queries {
		if q == key {
			return true
		}
	}
	return false
}

// NewAccessID returns a random access id.
func NewAccessID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// RevokedFile returns the list of revoked access ids of the users in dir.
func RevokedFile(dir string) string { return filepath.Join(dir, "revoked.list") }

// Allows reports whether the grants give at least role on table.
func (g Grants) Allows(table, role string) bool {
	have, ok := roleRank[g.Tables[table]]
	return ok && have >= roleRank[role]
}

// CheckRole fails for an unknown role name.
func CheckRole(role string) error {
	if _, ok := roleRank[role]; !ok {
		return ErrRole
	}
	return nil
}

// GrantsKey derives the key that authenticates grants files.
func GrantsKey(server *keyring.Keyring) ([]byte, error) {
	k, err := server.Active(PepperPurpose)
	if errors.Is(err, keyring.ErrUnknownPurpose) {
		return nil, ErrNoPepperKey
	}
	if err != nil {
		return nil, err
	}
	return k.Derive(grantsLabel, sha256.Size)
}

type sealedGrants struct {
	Grants Grants `json:"grants"`
	MAC    string `json:"mac"`
}

func grantsMAC(key []byte, g Grants) ([]byte, error) {
	body, err := json.Marshal(g)
	if err != nil {
		return nil, err
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte("pcl-grants/1|"))
	m.Write(body)
	return m.Sum(nil), nil
}

// SealGrants returns the grants file content, authenticated with key.
func SealGrants(key []byte, g Grants) ([]byte, error) {
	for _, role := range g.Tables {
		if err := CheckRole(role); err != nil {
			return nil, err
		}
	}
	mac, err := grantsMAC(key, g)
	if err != nil {
		return nil, err
	}
	return json.Marshal(sealedGrants{Grants: g, MAC: base64.StdEncoding.EncodeToString(mac)})
}

// OpenGrants checks and decodes a grants file for user.
func OpenGrants(key []byte, user string, data []byte) (Grants, error) {
	var s sealedGrants
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return Grants{}, ErrGrantsShape
	}
	got, err := base64.StdEncoding.DecodeString(s.MAC)
	if err != nil {
		return Grants{}, ErrGrantsShape
	}
	want, err := grantsMAC(key, s.Grants)
	if err != nil || !hmac.Equal(got, want) {
		return Grants{}, ErrGrantsMAC
	}
	if s.Grants.User != user { // a file copied from another user
		return Grants{}, ErrGrantsMAC
	}
	return s.Grants, nil
}

// GrantsFile returns the grants file of user in dir, or ErrUserName.
func GrantsFile(dir, user string) (string, error) {
	if _, err := UserFile(dir, user); err != nil {
		return "", err
	}
	return filepath.Join(dir, user+".grants"), nil
}

// BlockFile returns the block marker of user in dir (pclited, PROPOSALS
// P10), or ErrUserName.
func BlockFile(dir, user string) (string, error) {
	if _, err := UserFile(dir, user); err != nil {
		return "", err
	}
	return filepath.Join(dir, user+".blocked"), nil
}
