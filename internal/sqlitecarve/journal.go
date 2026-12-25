package sqlitecarve

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"
)

const maxSidecarBytes = 128 << 20 // 128 MiB safety cap for -wal / -journal sidecars

func readBoundedFile(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Size() > maxBytes {
		return nil, fmt.Errorf("sqlitecarve: sidecar %q exceeds %d-byte limit (%d bytes)", path, maxBytes, st.Size())
	}
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > maxBytes {
		return nil, fmt.Errorf("sqlitecarve: sidecar %q exceeds %d-byte limit", path, maxBytes)
	}
	return b, nil
}

var rollbackJournalMagic = []byte{0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7}

// JournalPage represents a single pre-image database page read from a SQLite3 -journal file.
type JournalPage struct {
	PageNo uint32
	Data   []byte
}

// JournalSnapshot holds parsed pages from a live or PERSIST-zeroed SQLite3 rollback -journal sidecar.
type JournalSnapshot struct {
	PageSize   int
	SectorSize int
	ZeroedHdr  bool // true when PRAGMA journal_mode=PERSIST zeroed the journal header
	Pages      map[uint32][]byte
	AllPages   []JournalPage
}

func isValidPowerOfTwo(v, minV, maxV int) bool {
	return v >= minV && v <= maxV && (v&(v-1)) == 0
}

func isAllZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

func alignUp(v, align int) int {
	if align <= 1 {
		return v
	}
	rem := v % align
	if rem == 0 {
		return v
	}
	return v + (align - rem)
}

// ReadRollbackJournal parses a SQLite3 rollback -journal file read-only.
// It supports both active journals carrying the 8-byte header magic (including multi-segment
// journals) and committed PRAGMA journal_mode=PERSIST journals whose header sector was zeroed.
func ReadRollbackJournal(journalPath string, fallbackPageSize int) (*JournalSnapshot, error) {
	b, err := readBoundedFile(journalPath, maxSidecarBytes)
	if err != nil {
		return nil, err
	}
	if !isValidPowerOfTwo(fallbackPageSize, 512, 65536) {
		fallbackPageSize = 4096
	}
	if len(b) < 28 {
		return &JournalSnapshot{PageSize: fallbackPageSize, SectorSize: 512, Pages: map[uint32][]byte{}}, nil
	}

	if bytes.Equal(b[0:8], rollbackJournalMagic) {
		return readMagicJournalSegments(b, fallbackPageSize), nil
	}

	if isAllZero(b[0:8]) {
		return readZeroedPersistJournal(b, fallbackPageSize), nil
	}

	return nil, fmt.Errorf("sqlitecarve: invalid rollback journal header magic")
}

func readMagicJournalSegments(b []byte, fallbackPageSize int) *JournalSnapshot {
	snap := &JournalSnapshot{
		PageSize:   fallbackPageSize,
		SectorSize: 512,
		Pages:      make(map[uint32][]byte),
	}
	off := 0
	for off+28 <= len(b) && bytes.Equal(b[off:off+8], rollbackJournalMagic) {
		pageCount := int32(binary.BigEndian.Uint32(b[off+8 : off+12]))
		secSz := int(binary.BigEndian.Uint32(b[off+20 : off+24]))
		pgSz := int(binary.BigEndian.Uint32(b[off+24 : off+28]))

		if !isValidPowerOfTwo(secSz, 512, 65536) {
			secSz = 512
		}
		if !isValidPowerOfTwo(pgSz, 512, 65536) {
			pgSz = fallbackPageSize
		}
		snap.SectorSize = secSz
		snap.PageSize = pgSz

		recOff := off + secSz
		recStride := 4 + pgSz + 4
		readCount := 0
		for recOff+recStride <= len(b) {
			if pageCount > 0 && readCount >= int(pageCount) {
				break
			}
			// If pageCount == 0 (unfinalized crash journal), stop if the next sector begins a new segment header.
			if pageCount <= 0 && bytes.Equal(b[recOff:recOff+8], rollbackJournalMagic) {
				break
			}
			pgNo := binary.BigEndian.Uint32(b[recOff : recOff+4])
			if pgNo == 0 || pgNo > 10000000 {
				break
			}
			pgData := make([]byte, pgSz)
			copy(pgData, b[recOff+4:recOff+4+pgSz])
			if _, exists := snap.Pages[pgNo]; !exists {
				snap.Pages[pgNo] = pgData
			}
			snap.AllPages = append(snap.AllPages, JournalPage{PageNo: pgNo, Data: pgData})
			recOff += recStride
			readCount++
		}
		nextSeg := alignUp(recOff, secSz)
		if nextSeg <= off {
			break
		}
		off = nextSeg
	}
	return snap
}

func readZeroedPersistJournal(b []byte, fallbackPageSize int) *JournalSnapshot {
	snap := &JournalSnapshot{
		PageSize:   fallbackPageSize,
		SectorSize: 512,
		ZeroedHdr:  true,
		Pages:      make(map[uint32][]byte),
	}
	recStride := 4 + fallbackPageSize + 4
	// Common OS/SQLite sector alignments are 512, 1024, 2048, 4096, and 8192 bytes.
	for _, candidateSec := range []int{512, 1024, 2048, 4096, 8192} {
		if candidateSec+recStride > len(b) {
			continue
		}
		// Check whether the first record looks like a plausible SQLite page number and B-tree page.
		pgNo := binary.BigEndian.Uint32(b[candidateSec : candidateSec+4])
		if pgNo == 0 || pgNo > 10000000 {
			continue
		}
		pgSlice := b[candidateSec+4 : candidateSec+4+fallbackPageSize]
		if !looksLikeSQLitePage(pgSlice, pgNo) {
			continue
		}
		snap.SectorSize = candidateSec
		off := candidateSec
		for off+recStride <= len(b) {
			pno := binary.BigEndian.Uint32(b[off : off+4])
			if pno == 0 {
				break
			}
			if pno > 10000000 {
				off += recStride
				continue
			}
			pgData := make([]byte, fallbackPageSize)
			copy(pgData, b[off+4:off+4+fallbackPageSize])
			if !looksLikeSQLitePage(pgData, pno) {
				off += recStride
				continue
			}
			if _, exists := snap.Pages[pno]; !exists {
				snap.Pages[pno] = pgData
			}
			snap.AllPages = append(snap.AllPages, JournalPage{PageNo: pno, Data: pgData})
			off += recStride
		}
		if len(snap.AllPages) > 0 {
			return snap
		}
	}
	return snap
}

func looksLikeSQLitePage(page []byte, pgNo uint32) bool {
	bhdrOff := 0
	if pgNo == 1 {
		bhdrOff = 100
	}
	if len(page) < bhdrOff+12 {
		return false
	}
	ptype := page[bhdrOff]
	switch ptype {
	case 0x02, 0x05, 0x0A, 0x0D:
		return true
	}
	// Overflow or freelist trunk/leaf pages can also appear in rollback journals; accept non-zero data only if header B-tree matches or non-empty text exists.
	return false
}

// CarveRollbackJournal extracts historical/deleted rows from a SQLite3 rollback -journal sidecar.
func CarveRollbackJournal(journalPath string, fallbackPageSize int, encoding uint32, skipTexts map[string]bool) []RowRecord {
	snap, err := ReadRollbackJournal(journalPath, fallbackPageSize)
	if err != nil || snap == nil || len(snap.AllPages) == 0 {
		return nil
	}
	if encoding == 0 {
		encoding = 1
	}
	synthHdr := DBHeader{
		PageSize:     snap.PageSize,
		UsableSize:   snap.PageSize,
		TextEncoding: encoding,
	}
	seenText := make(map[string]bool, len(skipTexts))
	for k := range skipTexts {
		seenText[k] = true
	}

	var out []RowRecord
	for _, jp := range snap.AllPages {
		bhdrOff := 0
		if jp.PageNo == 1 {
			bhdrOff = 100
		}
		if len(jp.Data) >= bhdrOff+12 && (jp.Data[bhdrOff] == 0x0D || jp.Data[bhdrOff] == 0x0A) {
			isIndex := jp.Data[bhdrOff] == 0x0A
			cellCount := int(binary.BigEndian.Uint16(jp.Data[bhdrOff+3 : bhdrOff+5]))
			ptrOff := bhdrOff + 8
			if cellCount > 0 && ptrOff+cellCount*2 <= len(jp.Data) {
				for i := 0; i < cellCount; i++ {
					cOff := int(binary.BigEndian.Uint16(jp.Data[ptrOff+i*2 : ptrOff+i*2+2]))
					var (
						rowid   int64
						payload []byte
						ok      bool
					)
					if isIndex {
						payload, ok = assembleIndexPayload(nil, 0, synthHdr, jp.Data, cOff, snap.Pages)
					} else {
						rowid, payload, ok = assembleLeafPayload(nil, 0, synthHdr, jp.Data, cOff, snap.Pages)
					}
					if !ok {
						continue
					}
					vals, recOK := DecodeRecordWithEncoding(payload, encoding)
					if !recOK {
						continue
					}
					k := firstUsefulText(vals)
					if k != "" {
						if seenText[k] {
							continue
						}
						seenText[k] = true
					}
					out = append(out, RowRecord{
						Page:    jp.PageNo,
						RowID:   rowid,
						Deleted: true,
						Source:  "rollback_journal",
						Values:  vals,
					})
				}
			}
		}
		for _, rec := range CarvePageRecordsWithEncoding(jp.Data, jp.PageNo, "rollback_journal", bhdrOff, encoding) {
			k := firstUsefulText(rec.Values)
			if k == "" || seenText[k] {
				continue
			}
			seenText[k] = true
			out = append(out, rec)
		}
	}
	return out
}
