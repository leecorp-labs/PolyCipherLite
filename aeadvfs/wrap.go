package aeadvfs

import (
	"github.com/ncruces/go-sqlite3/util/vfsutil"
	"github.com/ncruces/go-sqlite3/vfs"
)

// Optional interfaces of the main database file, forwarded to the layer
// below (pattern taken from ncruces/go-sqlite3 vfs/adiantum, MIT). Memory
// mapping is deliberately not forwarded: SQLite must read through ReadAt.

func (f *dbFile) SharedMemory() vfs.SharedMemory { return vfsutil.WrapSharedMemory(f.File) }

func (f *dbFile) LockState() vfs.LockLevel { return vfsutil.WrapLockState(f.File) }

func (f *dbFile) PersistWAL() bool { return vfsutil.WrapPersistWAL(f.File) }

func (f *dbFile) SetPersistWAL(keepWAL bool) { vfsutil.WrapSetPersistWAL(f.File, keepWAL) }

func (f *dbFile) HasMoved() (bool, error) { return vfsutil.WrapHasMoved(f.File) }

func (f *dbFile) Overwrite() error { return vfsutil.WrapOverwrite(f.File) }

func (f *dbFile) SyncSuper(super string) error { return vfsutil.WrapSyncSuper(f.File, super) }

func (f *dbFile) CommitPhaseTwo() error { return vfsutil.WrapCommitPhaseTwo(f.File) }

func (f *dbFile) BeginAtomicWrite() error { return vfsutil.WrapBeginAtomicWrite(f.File) }

func (f *dbFile) CommitAtomicWrite() error { return vfsutil.WrapCommitAtomicWrite(f.File) }

func (f *dbFile) RollbackAtomicWrite() error { return vfsutil.WrapRollbackAtomicWrite(f.File) }

func (f *dbFile) CheckpointStart() { vfsutil.WrapCheckpointStart(f.File) }

func (f *dbFile) CheckpointDone() { vfsutil.WrapCheckpointDone(f.File) }

func (f *dbFile) BusyHandler(handler func() bool) { vfsutil.WrapBusyHandler(f.File, handler) }

func (f *dbFile) ChunkSize(size int) { vfsutil.WrapChunkSize(f.File, size) }

func (f *dbFile) SizeHint(size int64) error { return vfsutil.WrapSizeHint(f.File, size) }
