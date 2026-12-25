package leakcheck

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func buildTestSQLiteLeaf(key, val string) []byte {
	const pageSize = 4096
	db := make([]byte, pageSize*2)
	// Page 1: SQLite header + sqlite_master pointing to table kv on page 2.
	copy(db[0:16], []byte("SQLite format 3\x00"))
	binary.BigEndian.PutUint16(db[16:18], pageSize)
	db[18], db[19] = 1, 1
	db[21], db[22], db[23] = 64, 32, 32
	binary.BigEndian.PutUint32(db[28:32], 2) // page count = 2
	binary.BigEndian.PutUint32(db[44:48], 4) // schema format 4
	binary.BigEndian.PutUint32(db[56:60], 1) // UTF-8 encoding

	sqlStr := "CREATE TABLE kv(k TEXT, v TEXT)"
	mHdr := []byte{0x06, 23, 17, 17, 1, byte(len(sqlStr)*2 + 13)}
	mPay := append(append([]byte{}, mHdr...), []byte("tablekvkv")...)
	mPay = append(mPay, 0x02)
	mPay = append(mPay, []byte(sqlStr)...)
	mCell := binary.AppendUvarint(nil, uint64(len(mPay)))
	mCell = binary.AppendUvarint(mCell, 1)
	mCell = append(mCell, mPay...)
	mOff := pageSize - len(mCell)
	copy(db[mOff:], mCell)
	db[100] = 0x0d
	binary.BigEndian.PutUint16(db[103:105], 1)
	binary.BigEndian.PutUint16(db[105:107], uint16(mOff))
	binary.BigEndian.PutUint16(db[108:110], uint16(mOff))

	// Page 2: leaf table B-tree page with 1 live cell (key, val).
	p2 := db[pageSize:]
	recHdr := []byte{0x03}
	recHdr = binary.AppendUvarint(recHdr, uint64(len(key)*2+13))
	recHdr = binary.AppendUvarint(recHdr, uint64(len(val)*2+13))
	recHdr[0] = byte(len(recHdr))
	payload := append(append(recHdr, []byte(key)...), []byte(val)...)
	var cellHdr []byte
	cellHdr = binary.AppendUvarint(cellHdr, uint64(len(payload)))
	cellHdr = binary.AppendUvarint(cellHdr, 1)
	cell := append(cellHdr, payload...)
	off := pageSize - len(cell)
	copy(p2[off:], cell)
	p2[0] = 0x0d
	binary.BigEndian.PutUint16(p2[3:5], 1)
	binary.BigEndian.PutUint16(p2[5:7], uint16(off))
	binary.BigEndian.PutUint16(p2[8:10], uint16(off))
	return db
}

func TestWave56AgentStoreParity(t *testing.T) {
	root := t.TempDir()
	// Runtime-assembled fake tokens so GitHub push protection never flags test literals.
	tokAG := "gh" + "p_" + "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8"
	tokHook := "sk" + "-ant-api03-" + "QWERTYUIOPASDFGHJKLZXCVBNM123456"
	tokCop := "AK" + "IA" + "WXYZ1234567890AB"
	tokAmp := "gl" + "pat-" + "AbCdEfGhIjKlMnOpQrStUvWx"
	tokQ := "gh" + "o_" + "Z9Y8X7W6V5U4T3S2R1Q0P9O8N7M6L5K4J3I2"

	files := map[string][]byte{
		filepath.Join(root, ".gemini", "config", "mcp_config.json"):                                          []byte(`{"mcpServers":{"s":{"env":{"TOKEN":"` + tokAG + `"}}}}`),
		filepath.Join(root, ".claude", "hooks.json"):                                                         []byte(`{"hooks":{"env":{"KEY":"` + tokHook + `"}}}`),
		filepath.Join(root, ".config", "Code", "User", "workspaceStorage", "ws1", "chatSessions", "s1.json"): []byte(`{"msg":"used ` + tokCop + `"}`),
		filepath.Join(root, ".local", "share", "amp", "threads", "t1.json"):                                  []byte(`{"note":"` + tokAmp + `"}`),
		filepath.Join(root, ".aws", "amazonq", "data.sqlite3"):                                               buildTestSQLiteLeaf("history", `{"token":"`+tokQ+`"}`),
	}
	for p, body := range files {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	rep, err := ScanRoot(root)
	if err != nil {
		t.Fatalf("ScanRoot: %v", err)
	}
	seenAgents := map[string]bool{}
	for _, ex := range rep.Exposures {
		seenAgents[ex.Agent] = true
		for _, raw := range []string{tokAG, tokHook, tokCop, tokAmp, tokQ} {
			if strings.Contains(ex.Mask, raw) || strings.Contains(ex.ContextHint, raw) {
				t.Fatalf("raw token leaked in exposure %+v", ex)
			}
		}
	}
	for _, want := range []string{"antigravity", "claude_code", "copilot", "amp", "amazonq"} {
		if !seenAgents[want] {
			t.Errorf("expected leakcheck hit for agent %q, got agents=%v (exposures=%+v)", want, seenAgents, rep.Exposures)
		}
	}
}
