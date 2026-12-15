package sqlitecarve

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestExtractAndCarve_UTF16LE_Freeblock_And_MultiCommitWALHistory(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed; skipping real sqlite3 fixture")
	}

	dir := t.TempDir()

	// 1. UTF-16LE DB + intra-page freeblock deletion without VACUUM.
	utf16DB := filepath.Join(dir, "utf16_freeblock.sqlite")
	scriptUTF16 := `
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
con.execute("PRAGMA encoding = 'UTF-16le';")
con.execute("PRAGMA secure_delete = OFF;")
con.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);")
con.execute("INSERT INTO notes VALUES (1, 'LIVE_UTF16_ROW_KEEP_ME_001');")
# Row 2 sandwiched between 1 and 3 -> DELETE creates intra-page freeblock!
con.execute("INSERT INTO notes VALUES (2, 'FREEBLOCK_DELETED_UTF16_SECRET_MARKER_XYZ_2026');")
con.execute("INSERT INTO notes VALUES (3, 'LIVE_UTF16_ROW_KEEP_ME_003');")
con.commit()
con.execute("DELETE FROM notes WHERE id = 2;")
con.commit()
con.close()
`
	if out, cerr := exec.Command(py, "-c", scriptUTF16, utf16DB).CombinedOutput(); cerr != nil {
		t.Fatalf("utf16 fixture failed: %v\n%s", cerr, string(out))
	}

	rows, _, err := ExtractAndCarve(utf16DB, []string{"notes"})
	if err != nil {
		t.Fatalf("ExtractAndCarve utf16 failed: %v", err)
	}
	sawLive := false
	sawFreeblock := false
	for _, r := range rows {
		for _, v := range r.Values {
			s := v.String()
			if strings.Contains(s, "LIVE_UTF16_ROW_KEEP_ME_001") && !r.Deleted {
				sawLive = true
			}
			if strings.Contains(s, "FREEBLOCK_DELETED_UTF16_SECRET_MARKER_XYZ_2026") && r.Deleted && r.Source == "freeblock" {
				sawFreeblock = true
			}
		}
	}
	if !sawLive {
		t.Errorf("failed to decode UTF-16LE live row; rows=%d", len(rows))
	}
	if !sawFreeblock {
		t.Errorf("failed to carve deleted UTF-16LE intra-page freeblock record; rows=%+v", rows)
	}

	// 2. Multi-commit WAL history: row added in commit #1, deleted in commit #2 without checkpointing.
	walHistDB := filepath.Join(dir, "wal_hist.sqlite")
	scriptWAL := `
import sqlite3, shutil, sys
db = sys.argv[1]
con = sqlite3.connect(db)
con.execute("PRAGMA journal_mode=WAL;")
con.execute("PRAGMA secure_delete=ON;")
con.execute("CREATE TABLE calls (id INTEGER PRIMARY KEY, tool_payload TEXT);")
con.execute("INSERT INTO calls VALUES (1, 'LIVE_CALL_SAFE');")
con.commit()
con.execute("INSERT INTO calls VALUES (2, 'HISTORICAL_WAL_COMMIT1_EXFIL_SHELL');")
con.commit()
# Now wipe row 2 cleanly with secure_delete=ON -> erased from latest page frame, MUST survive in earlier WAL frame!
con.execute("DELETE FROM calls WHERE id = 2;")
con.commit()
shutil.copy2(db + "-wal", db + ".walcopy")
con.close()
shutil.move(db + ".walcopy", db + "-wal")
`
	if out, cerr := exec.Command(py, "-c", scriptWAL, walHistDB).CombinedOutput(); cerr != nil {
		t.Fatalf("wal history fixture failed: %v\n%s", cerr, string(out))
	}

	walRows, walSnap, err := ExtractAndCarve(walHistDB, []string{"calls"})
	if err != nil {
		t.Fatalf("ExtractAndCarve walHist failed: %v", err)
	}
	if walSnap == nil || walSnap.FrameCount < 2 {
		t.Fatalf("expected multi-frame WAL snapshot, got %+v", walSnap)
	}
	sawHistory := false
	for _, r := range walRows {
		for _, v := range r.Values {
			if strings.Contains(v.String(), "HISTORICAL_WAL_COMMIT1_EXFIL_SHELL") && r.Deleted && r.Source == "wal_history" {
				sawHistory = true
			}
		}
	}
	if !sawHistory {
		t.Fatalf("failed to recover overwritten/deleted commit from earlier WAL frame (rows=%d)", len(walRows))
	}
}
