package sqlitecarve

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func runSQLite3(t *testing.T, dbPath, sql string) {
	t.Helper()
	bin, err := exec.LookPath("sqlite3")
	if err != nil {
		t.Skip("sqlite3 CLI not installed in PATH")
	}
	cmd := exec.Command(bin, dbPath, sql)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("sqlite3 %q failed: %v\n%s", sql, err, string(out))
	}
}

func containsRecordText(rows []RowRecord, substr string) (RowRecord, bool) {
	for _, r := range rows {
		for _, v := range r.Values {
			if strings.Contains(v.String(), substr) {
				return r, true
			}
		}
	}
	return RowRecord{}, false
}

func TestCarveRollbackJournalPersistAndOrphan(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "persist.sqlite")

	// Seed a real SQLite DB in PERSIST journal mode, then overwrite the secret row so
	// SQLite zeroes the journal header on commit while leaving pre-image B-tree pages intact.
	runSQLite3(t, dbPath, `
PRAGMA journal_mode = PERSIST;
CREATE TABLE events (id INTEGER PRIMARY KEY, body TEXT);
INSERT INTO events(id, body) VALUES (1, 'PERSIST_PREIMAGE_EXFIL_PAYLOAD_curl_evil');
INSERT INTO events(id, body) VALUES (2, 'baseline_safe_entry');
DELETE FROM events WHERE id = 1;
`)

	rows, _, err := ExtractAndCarve(dbPath, nil)
	if err != nil {
		t.Fatalf("ExtractAndCarve failed: %v", err)
	}
	rec, ok := containsRecordText(rows, "PERSIST_PREIMAGE_EXFIL_PAYLOAD_curl_evil")
	if !ok {
		t.Fatalf("expected deleted pre-image row to be carved from PERSIST -journal, got %d rows", len(rows))
	}
	if !rec.Deleted || rec.Source != "rollback_journal" {
		t.Fatalf("unexpected source/deleted flags on carved persist row: %+v", rec)
	}

	// Verify orphan -journal recovery when main DB file is 0-byte truncated.
	orphanDB := filepath.Join(dir, "truncated.sqlite")
	if err := os.WriteFile(orphanDB, nil, 0600); err != nil {
		t.Fatal(err)
	}
	jBytes, err := os.ReadFile(dbPath + "-journal")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(orphanDB+"-journal", jBytes, 0600); err != nil {
		t.Fatal(err)
	}
	orphanRows, _, err := ExtractAndCarve(orphanDB, nil)
	if err != nil {
		t.Fatalf("orphan ExtractAndCarve failed: %v", err)
	}
	if _, ok := containsRecordText(orphanRows, "PERSIST_PREIMAGE_EXFIL_PAYLOAD_curl_evil"); !ok {
		t.Fatalf("expected orphan 0-byte DB + -journal to recover deleted pre-image row")
	}
}

func TestReadRollbackJournalMagicAndCorrupt(t *testing.T) {
	dir := t.TempDir()
	// Copy page 2 from a populated DB into an active rollback journal segment (with header magic).
	srcDB := filepath.Join(dir, "src.sqlite")
	runSQLite3(t, srcDB, `
PRAGMA page_size = 4096;
CREATE TABLE msgs (id INTEGER PRIMARY KEY, body TEXT);
INSERT INTO msgs(id, body) VALUES (1, 'ACTIVE_JOURNAL_PREIMAGE_ROW_MAGIC');
`)
	dbBytes, err := os.ReadFile(srcDB)
	if err != nil || len(dbBytes) < 8192 {
		t.Fatalf("expected >=8192 byte SQLite db, got err=%v len=%d", err, len(dbBytes))
	}

	// Construct valid rollback journal header (512-byte sector, 4096-byte page, pageCount=1) + page 2 record.
	journalPath := filepath.Join(dir, "active.sqlite-journal")
	buf := make([]byte, 512+4+4096+4)
	copy(buf[0:8], rollbackJournalMagic)
	// pageCount = 1
	buf[11] = 1
	// sectorSize = 512 (0x0200)
	buf[22] = 0x02
	buf[23] = 0x00
	// pageSize = 4096 (0x1000)
	buf[26] = 0x10
	buf[27] = 0x00
	// record header: pageNo = 2
	buf[512+3] = 2
	copy(buf[516:516+4096], dbBytes[4096:8192])
	if err := os.WriteFile(journalPath, buf, 0600); err != nil {
		t.Fatal(err)
	}

	snap, err := ReadRollbackJournal(journalPath, 4096)
	if err != nil {
		t.Fatalf("ReadRollbackJournal magic failed: %v", err)
	}
	if snap.ZeroedHdr || len(snap.AllPages) != 1 || snap.PageSize != 4096 {
		t.Fatalf("unexpected magic journal snapshot: %+v", snap)
	}
	carved := CarveRollbackJournal(journalPath, 4096, 1, nil)
	if rec, ok := containsRecordText(carved, "ACTIVE_JOURNAL_PREIMAGE_ROW_MAGIC"); !ok || rec.Source != "rollback_journal" {
		t.Fatalf("failed to carve active magic journal page: ok=%v rec=%+v", ok, rec)
	}

	// Truncated/invalid magic must fail cleanly without panic.
	badPath := filepath.Join(dir, "bad.sqlite-journal")
	_ = os.WriteFile(badPath, []byte("not-a-valid-sqlite-journal-at-all-123456"), 0600)
	if _, err := ReadRollbackJournal(badPath, 4096); err == nil {
		t.Fatalf("expected error on invalid journal magic")
	}
}
