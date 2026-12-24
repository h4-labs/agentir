package leakcheck

import (
	"strings"
	"testing"
)

func BenchmarkScanTextClean256KiB(b *testing.B) {
	line := strings.Repeat("abcdefghijklmnopqrstuvwxyz0123456789 ", 7000) // ~259 KiB clean transcript line
	b.SetBytes(int64(len(line)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = ScanText(line)
	}
}

func BenchmarkScanTextWithSecret(b *testing.B) {
	line := `{"role":"assistant","content":"` + strings.Repeat("ordinary output ", 512) + `token=ghp_` + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8" + `"}`
	b.SetBytes(int64(len(line)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ms := ScanText(line)
		if len(ms) == 0 {
			b.Fatal("expected match")
		}
	}
}
