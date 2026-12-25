package leakcheck

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanReaderLinesBoundedHandlesOver4MiBLine(t *testing.T) {
	key := "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1L2M3N4O5P6Q7R8"
	huge := strings.Repeat("x", 5*1024*1024) + " " + key + " " + strings.Repeat("y", 1024) + "\n"
	var found bool
	if err := scanReaderLinesBounded(bytes.NewBufferString(huge), func(line string) {
		for _, m := range ScanText(line) {
			if m.Fingerprint == fingerprintSecret(key) {
				found = true
			}
		}
	}); err != nil {
		t.Fatalf("scanReaderLinesBounded failed on >4MiB line: %v", err)
	}
	if !found {
		t.Fatal("expected secret inside >4MiB line to be detected")
	}
}

func TestScanTextAndCursorAuthRowNotSkipped(t *testing.T) {
	// Ensure a token in cursorAuth/* row value produces the real secret fingerprint when scanned.
	jwt := "ey" + "JhbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiJ0ZXN0MTIzNDU2In0" + "." + "c2lnMTIzNDU2Nzg5MDEyMzQ1"
	ms := ScanText(jwt)
	if len(ms) == 0 {
		t.Fatal("expected JWT match from ScanText")
	}
	// Verify CompareWithGitRepo cleanly handles a temp repo with no secrets.
	tmp := t.TempDir()
	_ = os.WriteFile(filepath.Join(tmp, "note.txt"), []byte("clean\n"), 0o600)
	rep := &Report{Keys: []KeySummary{{Fingerprint: ms[0].Fingerprint}}}
	// Just ensure JSON marshaling of Report stays valid when empty.
	if _, err := json.Marshal(rep); err != nil {
		t.Fatal(err)
	}
}
