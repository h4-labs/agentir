package sqlitecarve

import (
	"os"
	"path/filepath"
	"testing"
)

func FuzzReadRollbackJournal(f *testing.F) {
	hdr := make([]byte, 512+4+512+4)
	copy(hdr[0:8], rollbackJournalMagic)
	hdr[11] = 1
	hdr[22] = 0x02
	hdr[26] = 0x02
	hdr[515] = 2
	hdr[516] = 0x0A
	f.Add(hdr, 512)
	f.Add(make([]byte, 1048), 512)
	f.Add([]byte("corrupt-journal"), 4096)

	f.Fuzz(func(t *testing.T, data []byte, fallbackSz int) {
		if len(data) > 65536 {
			return
		}
		p := filepath.Join(t.TempDir(), "fuzz.sqlite-journal")
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		_, _ = ReadRollbackJournal(p, fallbackSz)
		_ = CarveRollbackJournal(p, fallbackSz, 1, nil)
	})
}
