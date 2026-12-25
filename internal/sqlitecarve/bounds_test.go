package sqlitecarve

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestParseHeaderRejectsSmallUsableSize(t *testing.T) {
	var hdr [512]byte
	copy(hdr[0:16], SQLiteMagic)
	binary.BigEndian.PutUint16(hdr[16:18], 512)
	// reserved = 200 leaves usableSize = 312 (< 480 SQLite minimum).
	hdr[20] = 200
	if _, err := ParseHeader(bytes.NewReader(hdr[:]), int64(len(hdr))); err == nil {
		t.Fatal("expected ParseHeader error for usableSize < 480")
	}
}

func TestAssembleLeafPayloadRejectsTinyUsableSizeWithoutPanic(t *testing.T) {
	var page [512]byte
	// varint totalLen=600, rowid=1
	page[0], page[1] = 0x84, 0x58 // (4<<7)|0x58 = 600
	page[2] = 0x01
	badHdr := DBHeader{PageSize: 512, ReservedBytes: 476, UsableSize: 36}
	if _, _, ok := assembleLeafPayload(nil, 0, badHdr, page[:], 0, nil); ok {
		t.Fatal("expected invalid overflow payload rejected without panic")
	}
}
