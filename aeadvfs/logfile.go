package aeadvfs

import (
	"crypto/rand"

	"github.com/ncruces/go-sqlite3"
	"github.com/ncruces/go-sqlite3/vfs"
)

// WAL and rollback journal layouts (page size fixed at PageSize):
//
//	WAL:     32-byte header, then frames of a 24-byte header + one page.
//	journal: sector-sized headers, then records of a 4-byte page number,
//	         one page and a 4-byte checksum; pages start at offset ≡ 4 (mod 8).
const (
	walHeaderSize   = 32
	walFrameHdrSize = 24
	walFrameSize    = walFrameHdrSize + PageSize
)

// logFile seals the page images of a WAL or rollback journal. Headers and
// other small records stay as written; the adiantum layer below encrypts
// the whole file.
type logFile struct {
	vfs.File // the adiantum (block-encrypted) file
	keys     *pageKeys
	kind     byte
	buf      [walFrameSize]byte
	scratch  []byte

	// A WAL page image written in two parts. SQLite splits the write of a
	// padding frame at the sector-aligned sync point; the page is sealed
	// when it is complete. Losing the first part in a crash is the same as
	// a torn padding frame, which recovery discards.
	pending    []byte
	pendingOff int64

	// Continuous anchor (continuous.go): the database this WAL belongs to
	// and the frame headers written by this handle, by frame offset (8
	// bytes each, dropped when the WAL starts a new generation).
	owner   *aeadVFS
	db      string
	headers map[int64][8]byte
}

// walPageStart returns the start of the WAL page image containing off.
func walPageStart(off int64) (int64, bool) {
	if off < walHeaderSize+walFrameHdrSize {
		return 0, false
	}
	rel := (off - walHeaderSize) % walFrameSize
	if rel < walFrameHdrSize {
		return 0, false
	}
	return off - (rel - walFrameHdrSize), true
}

// isPage reports whether [off, off+n) is exactly one page image.
func (f *logFile) isPage(off int64, n int) bool {
	if n != PageSize {
		return false
	}
	if f.kind == kindWAL {
		return off >= walHeaderSize+walFrameHdrSize && (off-walHeaderSize-walFrameHdrSize)%walFrameSize == 0
	}
	return off%8 == 4
}

// isFrame reports whether [off, off+n) is one whole WAL frame. SQLite reads
// whole frames only while rebuilding the WAL index (recovery) and when
// recomputing checksums; it validates them with the WAL checksums.
func (f *logFile) isFrame(off int64, n int) bool {
	return f.kind == kindWAL && n == walFrameSize && off >= walHeaderSize && (off-walHeaderSize)%walFrameSize == 0
}

func (f *logFile) ReadAt(p []byte, off int64) (int, error) {
	switch {
	case f.isPage(off, len(p)):
		n, err := f.File.ReadAt(f.buf[:PageSize], off)
		if n != PageSize {
			return 0, err
		}
		if f.keys.open(p, f.buf[:PageSize], f.kind, off, f.scratch) != nil {
			return 0, sqlite3.IOERR_DATA
		}
		return n, nil

	case f.isFrame(off, len(p)):
		// A torn, cut or altered frame gets unpredictable bytes: SQLite's
		// frame checksum then fails, so recovery stops before this frame
		// instead of failing to open the database, and no chosen content
		// can be injected. A short read here is a frame cut by a crash
		// (Adiantum cannot decrypt an incomplete block).
		n, _ := f.File.ReadAt(f.buf[:], off)
		page := off + walFrameHdrSize
		if n == walFrameSize {
			copy(p, f.buf[:walFrameHdrSize])
			if f.keys.open(p[walFrameHdrSize:], f.buf[walFrameHdrSize:], f.kind, page, f.scratch) == nil {
				return n, nil
			}
		}
		if _, err := rand.Read(p); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	return f.File.ReadAt(p, off)
}

func (f *logFile) WriteAt(p []byte, off int64) (int, error) {
	if f.kind == kindWAL {
		f.noteHeader(p, off)
		if done, err := f.writePart(p, off); done {
			return len(p), err
		}
	}
	switch {
	case f.isPage(off, len(p)):
		done, err := f.follow(off-walFrameHdrSize, p)
		if err != nil {
			return 0, err
		}
		if err := f.keys.seal(f.buf[:PageSize], p, f.kind, off, f.scratch); err != nil {
			done(false)
			return 0, sqlite3.IOERR_WRITE
		}
		n, err := f.File.WriteAt(f.buf[:PageSize], off)
		done(err == nil)
		return n, err

	case f.isFrame(off, len(p)):
		f.noteHeader(p[:walFrameHdrSize], off)
		done, err := f.follow(off, p[walFrameHdrSize:])
		if err != nil {
			return 0, err
		}
		copy(f.buf[:], p[:walFrameHdrSize])
		page := off + walFrameHdrSize
		if err := f.keys.seal(f.buf[walFrameHdrSize:], p[walFrameHdrSize:], f.kind, page, f.scratch); err != nil {
			done(false)
			return 0, sqlite3.IOERR_WRITE
		}
		n, err := f.File.WriteAt(f.buf[:], off)
		done(err == nil)
		return n, err
	}
	return f.File.WriteAt(p, off)
}

// noteHeader keeps WAL frame headers for the continuous anchor, and resets
// it when the WAL header is rewritten (a new WAL generation).
func (f *logFile) noteHeader(p []byte, off int64) {
	if f.owner == nil {
		return
	}
	t := f.owner.tracker(f.db)
	if t == nil {
		return
	}
	switch {
	case off == 0 && len(p) >= walHeaderSize:
		t.restart()
		clear(f.headers)
	case len(p) == walFrameHdrSize && off >= walHeaderSize && (off-walHeaderSize)%walFrameSize == 0:
		if f.headers == nil {
			f.headers = map[int64][8]byte{}
		}
		var h [8]byte
		copy(h[:], p)
		f.headers[off] = h
	}
}

// follow hands the page image of the WAL frame at frameOff to the continuous
// anchor; the returned function reports whether the write succeeded.
func (f *logFile) follow(frameOff int64, page []byte) (func(bool), error) {
	nop := func(bool) {}
	if f.kind != kindWAL || f.owner == nil {
		return nop, nil
	}
	t := f.owner.tracker(f.db)
	if t == nil {
		return nop, nil
	}
	h, ok := f.headers[frameOff]
	if !ok {
		return nop, sqlite3.IOERR_WRITE // a page image without its frame header
	}
	// The header stays: SQLite may rewrite the page of a frame of the open
	// transaction in place, without writing its header again.
	pgno, commit := walFrameHeader(h[:])
	done, err := t.frame(frameOff, pgno, commit, page[:payloadSize])
	if err != nil {
		return nop, sqlite3.IOERR_WRITE
	}
	if done == nil {
		return nop, nil
	}
	return done, nil
}

// writePart handles writes covering only part of a WAL page image. It returns
// done=false for every other write.
func (f *logFile) writePart(p []byte, off int64) (done bool, err error) {
	if f.pending != nil && off == f.pendingOff+int64(len(f.pending)) {
		return true, f.continuePart(p)
	}
	start, inPage := walPageStart(off)
	if !inPage || (off == start && len(p) == PageSize) {
		return false, nil
	}
	if off != start || len(p) > PageSize {
		return true, sqlite3.IOERR_WRITE // only a prefix can start a split write
	}
	f.pending = append(make([]byte, 0, PageSize), p...)
	f.pendingOff = off
	return true, nil
}

// continuePart appends the next part of a split write and, once the page is
// complete, seals and writes it.
func (f *logFile) continuePart(p []byte) error {
	f.pending = append(f.pending, p...)
	switch {
	case len(f.pending) < PageSize:
		return nil
	case len(f.pending) > PageSize:
		f.pending = nil
		return sqlite3.IOERR_WRITE
	}
	start, page := f.pendingOff, f.pending
	f.pending = nil
	done, err := f.follow(start-walFrameHdrSize, page)
	if err != nil {
		return err
	}
	if err := f.keys.seal(f.buf[:PageSize], page, f.kind, start, f.scratch); err != nil {
		done(false)
		return sqlite3.IOERR_WRITE
	}
	_, err = f.File.WriteAt(f.buf[:PageSize], start)
	done(err == nil)
	return err
}

// Sync confirms the continuous anchor of a commit once the WAL is durable.
func (f *logFile) Sync(flags vfs.SyncFlag) error {
	err := f.File.Sync(flags)
	if err == nil && f.kind == kindWAL && f.owner != nil {
		if t := f.owner.tracker(f.db); t != nil {
			t.synced()
		}
	}
	return err
}

// Truncate drops a pending split write that the truncation removes.
func (f *logFile) Truncate(size int64) error {
	if f.pending != nil && f.pendingOff >= size {
		f.pending = nil
	}
	return f.File.Truncate(size)
}

func (f *logFile) Unwrap() vfs.File { return f.File }
