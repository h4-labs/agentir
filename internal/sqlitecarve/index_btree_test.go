package sqlitecarve

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

func buildIndexLeafPage(pageSize int, key, val string) []byte {
	page := make([]byte, pageSize)
	// SQLite record: hdrLen (3 bytes) + serialType(key) + serialType(val) + key + val
	stKey := byte(len(key)*2 + 13)
	stVal := byte(len(val)*2 + 13)
	rec := append([]byte{3, stKey, stVal}, []byte(key)...)
	rec = append(rec, []byte(val)...)
	// Index leaf cell has NO rowid: [payload_len varint][record].
	cell := append([]byte{byte(len(rec))}, rec...)

	cellOff := pageSize - len(cell)
	copy(page[cellOff:], cell)

	page[0] = 0x0A // leaf index B-tree page
	binary.BigEndian.PutUint16(page[3:5], 1)
	binary.BigEndian.PutUint16(page[5:7], uint16(cellOff))
	binary.BigEndian.PutUint16(page[8:10], uint16(cellOff))
	return page
}

func TestReadTableBTree_IndexLeafWithoutRowid(t *testing.T) {
	page := buildIndexLeafPage(4096, "api_key", "synthetic_token_value_123456")
	hdr := DBHeader{
		PageSize:     4096,
		UsableSize:   4096,
		TextEncoding: 1,
	}
	rows := readTableBTree(bytes.NewReader(page), int64(len(page)), hdr, 1, "kv_without_rowid", nil, make(map[uint32]bool), true)
	// Note: rootPage=1 skips 100-byte DB header; verify page 2 instead (rootPage=2).
	buf := make([]byte, 8192)
	copy(buf[4096:], page)
	rows = readTableBTree(bytes.NewReader(buf), int64(len(buf)), hdr, 2, "kv_without_rowid", nil, make(map[uint32]bool), true)
	if len(rows) != 1 {
		t.Fatalf("expected 1 row from 0x0A index leaf B-tree page, got %d (%+v)", len(rows), rows)
	}
	if rows[0].Table != "kv_without_rowid" || rows[0].Deleted {
		t.Fatalf("unexpected row metadata: %+v", rows[0])
	}
	if len(rows[0].Values) != 2 || rows[0].Values[0].String() != "api_key" || !strings.Contains(rows[0].Values[1].String(), "synthetic_token_value_123456") {
		t.Fatalf("unexpected decoded index values: %+v", rows[0].Values)
	}
}
