package aeadvfs

import (
	"encoding/binary"
	"errors"
	"io"

	"github.com/ncruces/go-sqlite3"
	"github.com/ncruces/go-sqlite3/vfs"
)

// dbFile is the main database file: every PageSize block is a sealed page.
type dbFile struct {
	vfs.File // the adiantum (block-encrypted) file
	keys     *pageKeys
	buf      [PageSize]byte
	plain    [PageSize]byte
	scratch  []byte
	owner    *aeadVFS
	db       string // database path, key of the continuous anchor
}

// ReadAt reads whole pages and copies the requested range. SQLite reads only
// whole pages, except the 100-byte header of page 1 when it opens the file.
func (f *dbFile) ReadAt(p []byte, off int64) (int, error) {
	n := 0
	for n < len(p) {
		pos := off + int64(n)
		page := pos &^ (PageSize - 1)
		dst := f.plain[:]
		if pos == page && len(p)-n >= PageSize {
			dst = p[n : n+PageSize] // whole page: decrypt in place
		}
		if err := f.readPage(dst, page); err != nil {
			return n, err
		}
		if &dst[0] != &p[n] {
			n += copy(p[n:], dst[pos-page:])
		} else {
			n += PageSize
		}
	}
	return n, nil
}

func (f *dbFile) readPage(dst []byte, off int64) error {
	m, err := f.File.ReadAt(f.buf[:], off)
	switch {
	case m == 0 && errors.Is(err, io.EOF):
		return io.EOF // past the end: SQLite treats it as a short read
	case m != PageSize:
		if err == nil || errors.Is(err, io.EOF) {
			err = sqlite3.IOERR_SHORT_READ
		}
		return err
	}
	if f.keys.open(dst, f.buf[:], kindDB, off, f.scratch) != nil {
		return sqlite3.IOERR_DATA
	}
	return nil
}

// WriteAt accepts only whole, aligned pages. Page 1 must declare PageSize and
// ReserveBytes, otherwise SQLite would store data where the tag goes.
func (f *dbFile) WriteAt(p []byte, off int64) (int, error) {
	if off%PageSize != 0 || len(p)%PageSize != 0 {
		return 0, sqlite3.IOERR_WRITE
	}
	for n := 0; n < len(p); n += PageSize {
		page := p[n : n+PageSize]
		pos := off + int64(n)
		if pos == 0 && !validHeader(page) {
			return n, sqlite3.IOERR_WRITE
		}
		if err := f.keys.seal(f.buf[:], page, kindDB, pos, f.scratch); err != nil {
			return n, sqlite3.IOERR_WRITE
		}
		if _, err := f.File.WriteAt(f.buf[:], pos); err != nil {
			return n, err
		}
	}
	return len(p), nil
}

// validHeader checks the page size (bytes 16-17) and the reserved bytes per
// page (byte 20) of an SQLite database header.
func validHeader(page []byte) bool {
	return binary.BigEndian.Uint16(page[16:18]) == PageSize && page[20] == ReserveBytes
}

// DeviceCharacteristics drops sub-page reads: a page is authenticated whole.
func (f *dbFile) DeviceCharacteristics() vfs.DeviceCharacteristic {
	return f.File.DeviceCharacteristics() &^ vfs.IOCAP_SUBPAGE_READ
}

// Pragma refuses to change the page size or the block key at run time.
func (f *dbFile) Pragma(name, value string) (string, error) {
	switch name {
	case "page_size":
		if value != "" {
			return "", nil // ignored: the page size is fixed
		}
	case "key", "hexkey", "textkey", "rekey":
		return "", sqlite3.MISUSE
	case anchorPragma:
		return f.anchor()
	case continuousPragma:
		return f.startContinuous(value)
	case keyUsagePragma:
		return f.keyUsage()
	}
	return wrapPragma(f.File, name, value)
}

func (f *dbFile) Unwrap() vfs.File { return f.File }
