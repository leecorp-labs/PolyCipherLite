// Package aeadvfs is an SQLite VFS (for ncruces/go-sqlite3) that encrypts and
// authenticates every database page.
//
// Two layers, both keyed from one keyring purpose:
//
//   - every page image of the main database, its WAL and its rollback journal
//     is sealed with XChaCha20-Poly1305 inside the bytes SQLite reserves at
//     the end of each page (ReserveBytes); a modified, moved or foreign page
//     fails to read with an I/O error instead of returning altered data;
//   - below that, the whole file (headers included) is encrypted with
//     Adiantum through the "adiantum" VFS of ncruces/go-sqlite3, which also
//     handles partial-block writes and their locking. Temporary files get only
//     this layer, with random keys.
//
// Pages are sealed with the active key of the purpose; older keys still
// decrypt the pages they sealed, so a rotation takes effect page by page and
// VACUUM re-seals the whole database. The Adiantum layer uses key id 1 of the
// purpose for the life of the database.
//
// Open a database with Open (or call Setup on each new connection) so SQLite
// reserves the bytes before the first page is written.
package aeadvfs

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync"

	"github.com/leecorp-labs/PolyCipherLite/internal/aeadcache"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
	"github.com/ncruces/go-sqlite3"
	"github.com/ncruces/go-sqlite3/util/vfsutil"
	"github.com/ncruces/go-sqlite3/vfs"
	"github.com/ncruces/go-sqlite3/vfs/adiantum"
	"lukechampine.com/adiantum/hbsh"

	lcadiantum "lukechampine.com/adiantum"
)

type aeadVFS struct {
	block    vfs.VFS
	keys     *pageKeys
	blockKey string // hex, given to the Adiantum layer through its pragma

	mu       sync.RWMutex
	trackers map[string]*tracker // continuous anchors, by database path
}

// Register registers under name a VFS whose keys come from purpose in r. The
// purpose must already have a key. Use one purpose per database file: pages
// of two files sharing a purpose could be swapped at the same offset.
func Register(name string, r *keyring.Keyring, purpose string) error {
	if r == nil {
		return errors.New("aeadvfs: nil keyring")
	}
	first, err := r.Lookup(purpose, 1)
	if err != nil {
		return err
	}
	blockKey, err := first.Derive(labelBlock, 32)
	if err != nil {
		return err
	}
	v := &aeadVFS{
		block:    adiantum.Wrap(vfs.Find(""), tempKeys{}),
		keys:     &pageKeys{aeadcache.New(r, purpose, labelPage)},
		blockKey: hex.EncodeToString(blockKey),
		trackers: map[string]*tracker{},
	}
	clear(blockKey)
	vfs.Register(name, v)
	return nil
}

// ErrVFS means a name that was not registered with Register: going on would
// read or write files without this package's encryption.
var ErrVFS = errors.New("aeadvfs: VFS not registered by this package")

func checkVFS(name string) error {
	if _, ok := vfs.Find(name).(*aeadVFS); !ok || name == "" {
		return ErrVFS
	}
	return nil
}

func (v *aeadVFS) Open(name string, flags vfs.OpenFlag) (vfs.File, vfs.OpenFlag, error) {
	if name == "" {
		return v.OpenFilename(nil, flags)
	}
	return nil, flags, sqlite3.CANTOPEN
}

// OpenFilename routes each file to its layers.
func (v *aeadVFS) OpenFilename(name *vfs.Filename, flags vfs.OpenFlag) (vfs.File, vfs.OpenFlag, error) {
	if name != nil {
		params := name.URIParameters()
		for _, k := range []string{"key", "hexkey", "textkey"} {
			if _, ok := params[k]; ok {
				return nil, flags, sqlite3.CANTOPEN // keys come from the keyring only
			}
		}
	}
	file, flags, err := vfsutil.WrapOpenFilename(v.block, name, flags)
	if err != nil {
		return file, flags, err
	}
	db := ""
	if name != nil {
		db = name.Database()
	}
	switch {
	case flags&vfs.OPEN_MAIN_DB != 0:
		// The Adiantum layer waits for its key as a pragma; give it ours.
		if _, err := wrapPragma(file, "hexkey", v.blockKey); err != nil {
			_ = file.Close()
			return nil, flags, sqlite3.IOERR_BADKEY
		}
		return &dbFile{File: file, keys: v.keys, scratch: make([]byte, 0, aadSize), owner: v, db: db}, flags, nil
	case flags&vfs.OPEN_WAL != 0:
		return &logFile{File: file, keys: v.keys, kind: kindWAL, scratch: make([]byte, 0, aadSize), owner: v, db: db}, flags, nil
	case flags&vfs.OPEN_MAIN_JOURNAL != 0:
		return &logFile{File: file, keys: v.keys, kind: kindJournal, scratch: make([]byte, 0, aadSize)}, flags, nil
	}
	return file, flags, nil
}

func (v *aeadVFS) Delete(name string, syncDir bool) error { return v.block.Delete(name, syncDir) }

func (v *aeadVFS) Access(name string, flags vfs.AccessFlag) (bool, error) {
	return v.block.Access(name, flags)
}

func (v *aeadVFS) FullPathname(name string) (string, error) { return v.block.FullPathname(name) }

// tempKeys feeds the Adiantum layer: random keys for temporary files, and the
// 32-byte key given by pragma for the main database (inherited by its WAL and
// journal). Text keys are not accepted.
type tempKeys struct{}

func (tempKeys) KDF(secret string) []byte {
	if secret != "" {
		return nil
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil
	}
	return key
}

func (tempKeys) HBSH(key []byte) *hbsh.HBSH {
	if len(key) != 32 {
		return nil
	}
	return lcadiantum.New(key)
}

func wrapPragma(f vfs.File, name, value string) (string, error) {
	return vfsutil.WrapPragma(f, name, value)
}
