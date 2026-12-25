package sqlitecarve

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func buildSynthRecord(cols ...string) []byte {
	var hdr bytes.Buffer
	var body bytes.Buffer
	hdr.WriteByte(0x00) // header size placeholder
	for _, s := range cols {
		st := uint64(13 + 2*len(s))
		if st >= 128 {
			panic("synthetic helper expects single-byte SQLite varint serial type")
		}
		hdr.WriteByte(byte(st))
		body.WriteString(s)
	}
	hb := hdr.Bytes()
	hb[0] = byte(len(hb))
	out := append([]byte(nil), hb...)
	out = append(out, body.Bytes()...)
	return out
}

func TestCarveFreelist_TrunkSlackAndIndexLeaf(t *testing.T) {
	const pageSize = 4096
	db := make([]byte, pageSize*3)

	// Page 2 = freelist trunk: nextTrunk=0, leafCount=1, leaf[0]=3, slack carries deleted record!
	pg2 := db[pageSize : pageSize*2]
	binary.BigEndian.PutUint32(pg2[0:4], 0)
	binary.BigEndian.PutUint32(pg2[4:8], 1)
	binary.BigEndian.PutUint32(pg2[8:12], 3)
	slackRec := buildSynthRecord("prompt", "slack_deleted_agent_prompt_payload_123")
	var cell bytes.Buffer
	cell.WriteByte(byte(len(slackRec)))
	cell.WriteByte(7)
	cell.Write(slackRec)
	copy(pg2[64:], cell.Bytes())

	// Page 3 = freed 0x0A index leaf page holding a WITHOUT ROWID-style row.
	pg3 := db[pageSize*2 : pageSize*3]
	pg3[0] = 0x0A
	binary.BigEndian.PutUint16(pg3[3:5], 1)
	idxRec := buildSynthRecord("token", "index_leaf_freed_secret_token_payload_999")
	var idxCell bytes.Buffer
	idxCell.WriteByte(byte(len(idxRec)))
	idxCell.Write(idxRec)
	cOff := pageSize - idxCell.Len()
	binary.BigEndian.PutUint16(pg3[8:10], uint16(cOff))
	copy(pg3[cOff:], idxCell.Bytes())

	hdr := DBHeader{
		PageSize:          pageSize,
		UsableSize:        pageSize,
		TextEncoding:      1,
		FirstFreelistPage: 2,
	}
	rows := CarveFreelist(bytes.NewReader(db), int64(len(db)), hdr, nil)
	var sawSlack, sawIndex bool
	for _, r := range rows {
		for _, v := range r.Values {
			if v.String() == "slack_deleted_agent_prompt_payload_123" && r.Source == "freelist_trunk_slack" {
				sawSlack = true
			}
			if v.String() == "index_leaf_freed_secret_token_payload_999" && r.Source == "freelist" && r.Deleted {
				sawIndex = true
			}
		}
	}
	if !sawSlack {
		t.Fatalf("expected freelist_trunk_slack carved record, got %+v", rows)
	}
	if !sawIndex {
		t.Fatalf("expected freed 0x0A index leaf record, got %+v", rows)
	}
}
