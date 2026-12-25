package sqlitecarve

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func FuzzDecodeRecord(f *testing.F) {
	f.Add([]byte{0x03, 0x01, 0x01, 0x42}, uint32(1))
	f.Add([]byte{0x04, 0x17, 0x09, 'h', 'e', 'l', 'l', 'o'}, uint32(1))
	f.Add([]byte{0x03, 0x07, 0x00, 0, 0, 0, 0, 0, 0, 0, 0}, uint32(2))
	f.Add([]byte{0x02, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, uint32(3))
	f.Fuzz(func(t *testing.T, data []byte, enc uint32) {
		enc = (enc % 3) + 1
		_, _ = DecodeRecordWithEncoding(data, enc)
		_, _ = DecodeRecordPartialWithEncoding(data, enc)
	})
}

func FuzzCarvePageRecords(f *testing.F) {
	seed := make([]byte, 256)
	copy(seed[16:], []byte{0x12, 0x01, 0x03, 0x09, 0x29, 's', 'e', 'c', 'r', 'e', 't', '-', 't', 'o', 'k', 'e', 'n'})
	f.Add(seed, uint32(1))
	f.Fuzz(func(t *testing.T, page []byte, enc uint32) {
		if len(page) > 65536 {
			return
		}
		enc = (enc % 3) + 1
		_ = CarvePageRecordsWithEncoding(page, 2, "fuzz", 0, enc)
	})
}

func TestCarvePageRecordsRejectsHugeSerialTypeOverflow(t *testing.T) {
	// Craft a record header containing two 9-byte varints encoding math.MaxInt64
	// so naive dataBytes += sz would wrap negative on 64-bit platforms.
	maxVarint := []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff}
	page := make([]byte, 128)
	page[0] = 20 // payloadLen
	page[1] = 1  // rowid
	page[2] = 19 // hdrLen
	copy(page[3:], maxVarint)
	copy(page[12:], maxVarint)
	if recs := CarvePageRecords(page, 2, "test", 0); len(recs) != 0 {
		t.Fatalf("expected 0 carved records for overflowing serial types, got %d", len(recs))
	}
}

func TestAssembleLeafPayloadNoEagerHugeAlloc(t *testing.T) {
	page := make([]byte, 512)
	// Encode totalLen = 64 MiB (0x04000000), rowid = 1, ovPage = 0 (missing overflow chain).
	buf := bytes.NewBuffer(nil)
	// Varint for 64 MiB: 0x2000000? Let's encode 0x04000000 in SQLite big-endian 7-bit varint.
	var v [4]byte
	v[0] = 0x80 | 0x20 // << 21 = 0x04000000
	v[1] = 0x80
	v[2] = 0x80
	v[3] = 0x00
	buf.Write(v[:])
	buf.WriteByte(0x01) // rowid = 1
	copy(page, buf.Bytes())
	// Zero overflow page pointer.
	binary.BigEndian.PutUint32(page[477:481], 0)

	hdr := DBHeader{PageSize: 512, UsableSize: 512, TextEncoding: 1}
	if _, _, ok := assembleLeafPayload(nil, 0, hdr, page, 0, nil); ok {
		t.Fatal("expected assembleLeafPayload to reject missing overflow chain")
	}
}

func FuzzExtractAndCarve(f *testing.F) {
	f.Add([]byte("SQLite format 3\x00"), []byte{0x37, 0x7f, 0x06, 0x82}, []byte{0xd9, 0xd5, 0x05, 0xf9})
	f.Add([]byte{}, []byte{}, []byte{})
	f.Fuzz(func(t *testing.T, dbBytes, walBytes, jrnBytes []byte) {
		if len(dbBytes) > 131072 || len(walBytes) > 131072 || len(jrnBytes) > 131072 {
			return
		}
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "fuzz.db")
		_ = os.WriteFile(dbPath, dbBytes, 0o600)
		if len(walBytes) > 0 {
			_ = os.WriteFile(dbPath+"-wal", walBytes, 0o600)
		}
		if len(jrnBytes) > 0 {
			_ = os.WriteFile(dbPath+"-journal", jrnBytes, 0o600)
		}
		_, _, _ = ExtractAndCarve(dbPath, nil)
	})
}
