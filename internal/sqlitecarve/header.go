package sqlitecarve

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

var SQLiteMagic = []byte("SQLite format 3\x00")

var (
	ErrEmptyDB   = errors.New("sqlitecarve: database file is empty or truncated")
	ErrBadMagic  = errors.New("sqlitecarve: invalid SQLite3 header magic")
	ErrBadPageSz = errors.New("sqlitecarve: invalid SQLite3 page size")
)

// DBHeader holds key fields parsed from the 100-byte SQLite3 file header.
type DBHeader struct {
	PageSize          int
	ReservedBytes     int
	UsableSize        int
	FirstFreelistPage uint32
	FreelistPageCount uint32
	TextEncoding      uint32 // 1=UTF-8, 2=UTF-16LE, 3=UTF-16BE
	PageCount         uint32
}

// ParseHeader reads and validates the 100-byte SQLite3 file header in read-only mode.
func ParseHeader(r io.ReaderAt, fileSize int64) (DBHeader, error) {
	if fileSize < 100 {
		return DBHeader{}, ErrEmptyDB
	}
	var hdr [100]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return DBHeader{}, err
	}
	if !bytes.Equal(hdr[0:16], SQLiteMagic) {
		return DBHeader{}, ErrBadMagic
	}
	rawSz := binary.BigEndian.Uint16(hdr[16:18])
	pageSize := int(rawSz)
	if rawSz == 1 {
		pageSize = 65536
	}
	if pageSize < 512 || (pageSize&(pageSize-1)) != 0 {
		return DBHeader{}, fmt.Errorf("%w: %d", ErrBadPageSz, pageSize)
	}
	reserved := int(hdr[20])
	// SQLite file format requires usable page size (pageSize - reserved) >= 480.
	if pageSize-reserved < 480 {
		return DBHeader{}, fmt.Errorf("sqlitecarve: invalid reserved bytes %d for page size %d", reserved, pageSize)
	}
	return DBHeader{
		PageSize:          pageSize,
		ReservedBytes:     reserved,
		UsableSize:        pageSize - reserved,
		FirstFreelistPage: binary.BigEndian.Uint32(hdr[32:36]),
		FreelistPageCount: binary.BigEndian.Uint32(hdr[36:40]),
		TextEncoding:      binary.BigEndian.Uint32(hdr[56:60]),
		PageCount:         binary.BigEndian.Uint32(hdr[28:32]),
	}, nil
}
