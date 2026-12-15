package sqlitecarve

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestExtractAndCarve_RealSQLite3_WAL_Freelist_And_OrphanDB generates a genuine SQLite3 database
// in WAL mode via python3's sqlite3 module, verifies live extraction, uncheckpointed WAL extraction,
// deleted freelist/unallocated row carving, and orphan-WAL recovery on a 0-byte truncated DB.
func TestExtractAndCarve_RealSQLite3_WAL_Freelist_And_OrphanDB(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed; skipping live sqlite3 integration fixture")
	}

	dir := t.TempDir()
	dbPath := filepath.Join(dir, "state.sqlite")
	script := `
import sqlite3, sys
db = sys.argv[1]
con = sqlite3.connect(db)
con.execute("PRAGMA journal_mode=WAL;")
con.execute("PRAGMA secure_delete=OFF;")
con.execute("CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT);")
con.execute("INSERT INTO ItemTable VALUES ('cursorAuth/accessToken', 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig');")
con.execute("INSERT INTO ItemTable VALUES ('composer.composerData', 'live-composer-session-123456');")
# Fill a multi-page dataset then delete big rows so SQLite places pages onto freelist!
for i in range(40):
    con.execute("INSERT INTO ItemTable VALUES (?, ?)", (f"deleted_key_{i:02d}", f"FORENSIC_DELETED_SECRET_RECORD_{i:02d}_" + "A"*240))
con.commit()
con.execute("DELETE FROM ItemTable WHERE key LIKE 'deleted_key_%';")
con.commit()
con.execute("PRAGMA wal_checkpoint(TRUNCATE);")
# Now keep one uncheckpointed WAL frame holding a fresh session row!
con.execute("INSERT INTO ItemTable VALUES ('wal_uncheckpointed_key', 'WAL_UNCHECKPOINTED_PROMPT_EXFIL_TRACE');")
con.commit()
# Open second connection without checkpointing and leave WAL intact on disk
import shutil
shutil.copy2(db + "-wal", db + ".walcopy")
con.close()
shutil.move(db + ".walcopy", db + "-wal")
`
	cmd := exec.Command(py, "-c", script, dbPath)
	if out, cerr := cmd.CombinedOutput(); cerr != nil {
		t.Fatalf("python3 sqlite3 fixture failed: %v\n%s", cerr, string(out))
	}

	rows, snap, err := ExtractAndCarve(dbPath, nil)
	if err != nil {
		t.Fatalf("ExtractAndCarve: %v", err)
	}
	if snap == nil || snap.FrameCount == 0 {
		t.Fatalf("expected non-empty WAL snapshot, got %+v", snap)
	}

	foundLive := false
	foundWAL := false
	foundDeleted := false
	for _, r := range rows {
		joined := ""
		for _, v := range r.Values {
			joined += " " + v.String()
		}
		if strings.Contains(joined, "live-composer-session-123456") && !r.Deleted {
			foundLive = true
		}
		if strings.Contains(joined, "WAL_UNCHECKPOINTED_PROMPT_EXFIL_TRACE") {
			foundWAL = true
		}
		if strings.Contains(joined, "FORENSIC_DELETED_SECRET_RECORD_") && r.Deleted {
			foundDeleted = true
		}
	}
	if !foundLive {
		t.Errorf("failed to recover live row from B-tree (total rows=%d)", len(rows))
	}
	if !foundWAL {
		t.Errorf("failed to recover uncheckpointed WAL row (frames=%d, total rows=%d)", snap.FrameCount, len(rows))
	}
	if !foundDeleted {
		t.Errorf("failed to carve deleted freelist/unallocated record (total rows=%d)", len(rows))
	}

	// Simulate openai/codex#21750: truncate main DB to 0 bytes while orphan -wal exists on disk.
	orphanDB := filepath.Join(dir, "orphan_state_5.sqlite")
	if err := os.WriteFile(orphanDB, nil, 0600); err != nil {
		t.Fatal(err)
	}
	walBytes, err := os.ReadFile(dbPath + "-wal")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(orphanDB+"-wal", walBytes, 0600); err != nil {
		t.Fatal(err)
	}
	orphanRows, _, err := ExtractAndCarve(orphanDB, nil)
	if err != nil {
		t.Fatalf("ExtractAndCarve orphan WAL: %v", err)
	}
	foundOrphanWAL := false
	for _, r := range orphanRows {
		for _, v := range r.Values {
			if strings.Contains(v.String(), "WAL_UNCHECKPOINTED_PROMPT_EXFIL_TRACE") && r.Source == "orphan_wal" {
				foundOrphanWAL = true
			}
		}
	}
	if !foundOrphanWAL {
		t.Errorf("failed to recover uncheckpointed record from 0-byte truncated DB + orphan WAL (got %d rows)", len(orphanRows))
	}
}
