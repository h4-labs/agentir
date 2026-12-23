package sqlitecarve

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestReadWALVerifiesSaltChecksumAndCommit(t *testing.T) {
	const pgSize = 512
	var wal []byte
	hdr := make([]byte, 32)
	binary.BigEndian.PutUint32(hdr[0:4], walMagicLE)
	binary.BigEndian.PutUint32(hdr[4:8], 3007000)
	binary.BigEndian.PutUint32(hdr[8:12], pgSize)
	binary.BigEndian.PutUint32(hdr[16:20], 0x11112222) // salt1
	binary.BigEndian.PutUint32(hdr[20:24], 0x33334444) // salt2
	hs1, hs2 := walChecksum(hdr[0:24], 0, 0, true)
	binary.BigEndian.PutUint32(hdr[24:28], hs1)
	binary.BigEndian.PutUint32(hdr[28:32], hs2)
	wal = append(wal, hdr...)

	appendFrame := func(pgNo, commitSz, salt1, salt2 uint32, marker byte, corruptCksum bool) {
		fh := make([]byte, 24)
		pg := make([]byte, pgSize)
		pg[0] = marker
		binary.BigEndian.PutUint32(fh[0:4], pgNo)
		binary.BigEndian.PutUint32(fh[4:8], commitSz)
		binary.BigEndian.PutUint32(fh[8:12], salt1)
		binary.BigEndian.PutUint32(fh[12:16], salt2)
		s1, s2 := walChecksum(fh[0:8], hs1, hs2, true)
		s1, s2 = walChecksum(pg, s1, s2, true)
		if corruptCksum {
			s1 ^= 0xdeadbeef
		}
		binary.BigEndian.PutUint32(fh[16:20], s1)
		binary.BigEndian.PutUint32(fh[20:24], s2)
		if !corruptCksum && salt1 == 0x11112222 && salt2 == 0x33334444 {
			hs1, hs2 = s1, s2
		}
		wal = append(wal, fh...)
		wal = append(wal, pg...)
	}

	// Frame 1: valid committed frame for page 2.
	appendFrame(2, 2, 0x11112222, 0x33334444, 'A', false)
	// Frame 2: valid salt+checksum but uncommitted (commitSz == 0) for page 2.
	appendFrame(2, 0, 0x11112222, 0x33334444, 'B', false)
	// Frame 3: stale salt for page 2.
	appendFrame(2, 2, 0x99999999, 0x33334444, 'C', false)
	// Frame 4: bad checksum for page 3.
	appendFrame(3, 3, 0x11112222, 0x33334444, 'D', true)

	p := filepath.Join(t.TempDir(), "test.sqlite-wal")
	if err := os.WriteFile(p, wal, 0600); err != nil {
		t.Fatal(err)
	}
	snap, err := ReadWAL(p)
	if err != nil {
		t.Fatalf("ReadWAL: %v", err)
	}
	if !snap.ValidHdr || snap.FrameCount != 4 {
		t.Fatalf("unexpected header/count: valid=%v count=%d", snap.ValidHdr, snap.FrameCount)
	}
	if got := snap.Pages[2]; len(got) == 0 || got[0] != 'A' {
		t.Fatalf("expected committed valid frame 'A' on page 2, got %v", got)
	}
	if _, exists := snap.Pages[3]; exists {
		t.Fatal("bad-checksum frame must not enter live snap.Pages")
	}
	if !snap.AllFrames[0].Committed || snap.AllFrames[1].Committed || snap.AllFrames[2].SaltValid || snap.AllFrames[3].CksumValid {
		t.Fatalf("unexpected frame validity flags: %+v", []bool{
			snap.AllFrames[0].Committed,
			snap.AllFrames[1].Committed,
			snap.AllFrames[2].SaltValid,
			snap.AllFrames[3].CksumValid,
		})
	}
}

func TestOrphanWALUTF8DoesNotTriggerUTF16LEGarbage(t *testing.T) {
	utf8Page := make([]byte, 512)
	copy(utf8Page, `{"type":1,"text":"synthetic plain ascii payload inside orphan wal"}`)
	if walLooksUTF16LE([]WALFrame{{Data: utf8Page}}) {
		t.Fatal("plain ASCII UTF-8 page must not be classified as UTF-16LE")
	}
	u16Page := make([]byte, 512)
	s := "synthetic utf16le payload"
	for i := 0; i < len(s); i++ {
		u16Page[i*2] = s[i]
		u16Page[i*2+1] = 0
	}
	if !walLooksUTF16LE([]WALFrame{{Data: u16Page}}) {
		t.Fatal("UTF-16LE ASCII page should be classified as UTF-16LE")
	}
}
