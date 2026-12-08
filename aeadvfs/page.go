package aeadvfs

import (
	"crypto/rand"
	"encoding/binary"
	"errors"

	"github.com/leecorp-labs/PolyCipherLite/internal/aeadcache"
	"golang.org/x/crypto/chacha20poly1305"
)

// Page format, version 1. SQLite keeps the last ReserveBytes of every page
// for us, so offsets in the file stay those of SQLite:
//
//	[0:4052)    payload (the bytes SQLite uses), encrypted
//	[4052:4068) Poly1305 tag
//	[4068:4092) XChaCha20 nonce, random per write
//	[4092:4096) key id, little endian
//
// Associated data: format tag, file kind, file offset and key id, so a page
// cannot be moved to another offset, another kind of file, or relabeled with
// another key.
const (
	// PageSize is the only page size supported.
	PageSize = 4096
	// ReserveBytes is the per-page space reserved for the nonce, tag and key id.
	ReserveBytes = tagSize + nonceSize + keyIDSize

	tagSize     = 16
	nonceSize   = chacha20poly1305.NonceSizeX
	keyIDSize   = 4
	payloadSize = PageSize - ReserveBytes
	aadPrefix   = "pcl-vfs-page/1"
	aadSize     = len(aadPrefix) + 1 + 8 + keyIDSize
)

// File kinds bound into the associated data.
const (
	kindDB      byte = 'd'
	kindWAL     byte = 'w'
	kindJournal byte = 'j'
)

// Derivation labels of the subkeys taken from each keyring key.
const (
	labelPage  = "aeadvfs/page-aead"
	labelBlock = "aeadvfs/block-adiantum"
)

var errAuth = errors.New("aeadvfs: page authentication failed")

// pageKeys seals and opens pages with the AEADs of a keyring purpose.
type pageKeys struct{ *aeadcache.Cache }

func aad(dst []byte, kind byte, off int64, id uint32) []byte {
	dst = append(dst[:0], aadPrefix...)
	dst = append(dst, kind)
	dst = binary.LittleEndian.AppendUint64(dst, uint64(off)) //nolint:gosec // G115: SQLite file offsets are never negative
	return binary.LittleEndian.AppendUint32(dst, id)
}

// seal writes into dst (PageSize bytes) the sealed form of the payload of
// src, using the active key. src is not modified.
func (k *pageKeys) seal(dst, src []byte, kind byte, off int64, scratch []byte) error {
	id, a, err := k.Active()
	if err != nil {
		return err
	}
	nonce := dst[payloadSize+tagSize : PageSize-keyIDSize]
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	binary.LittleEndian.PutUint32(dst[PageSize-keyIDSize:], id)
	a.Seal(dst[:0], nonce, src[:payloadSize], aad(scratch, kind, off, id))
	return nil
}

// open decrypts the sealed page src into dst (PageSize bytes); the reserved
// area of dst is zeroed. It returns errAuth when the page was altered, moved
// or sealed with an unknown key.
func (k *pageKeys) open(dst, src []byte, kind byte, off int64, scratch []byte) error {
	id := binary.LittleEndian.Uint32(src[PageSize-keyIDSize:])
	a, err := k.Get(id)
	if err != nil {
		return errAuth
	}
	nonce := src[payloadSize+tagSize : PageSize-keyIDSize]
	if _, err := a.Open(dst[:0], nonce, src[:payloadSize+tagSize], aad(scratch, kind, off, id)); err != nil {
		return errAuth
	}
	clear(dst[payloadSize:PageSize])
	return nil
}
