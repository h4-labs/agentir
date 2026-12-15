package sqlitecarve

import (
	"encoding/binary"
	"fmt"
	"os"
)

const (
	walMagicLE = 0x377f0682
	walMagicBE = 0x377f0683
)

// WALSnapshot holds decoded pages and carved fallback rows from an active or orphan SQLite -wal file.
type WALSnapshot struct {
	PageSize   int
	FrameCount int
	Pages      map[uint32][]byte // latest WAL frame per page number
	AllFrames  []WALFrame
}

type WALFrame struct {
	PageNo     uint32
	CommitSize uint32
	Data       []byte
}

// ReadWAL parses an entire SQLite3 -wal sidecar read-only without needing the main DB file.
func ReadWAL(walPath string) (*WALSnapshot, error) {
	b, err := os.ReadFile(walPath)
	if err != nil {
		return nil, err
	}
	if len(b) < 32 {
		return &WALSnapshot{Pages: map[uint32][]byte{}}, nil
	}
	magic := binary.BigEndian.Uint32(b[0:4])
	if magic != walMagicLE && magic != walMagicBE {
		return nil, fmt.Errorf("sqlitecarve: invalid WAL magic 0x%x", magic)
	}
	pageSize := int(binary.BigEndian.Uint32(b[8:12]))
	if pageSize < 512 || pageSize > 65536 || (pageSize&(pageSize-1)) != 0 {
		return nil, fmt.Errorf("sqlitecarve: invalid WAL page size %d", pageSize)
	}

	snap := &WALSnapshot{
		PageSize: pageSize,
		Pages:    make(map[uint32][]byte),
	}
	stride := 24 + pageSize
	off := 32
	for off+stride <= len(b) {
		pgNo := binary.BigEndian.Uint32(b[off : off+4])
		commitSz := binary.BigEndian.Uint32(b[off+4 : off+8])
		pgData := make([]byte, pageSize)
		copy(pgData, b[off+24:off+stride])

		snap.FrameCount++
		snap.Pages[pgNo] = pgData
		snap.AllFrames = append(snap.AllFrames, WALFrame{
			PageNo:     pgNo,
			CommitSize: commitSz,
			Data:       pgData,
		})
		off += stride
	}
	return snap, nil
}

// ExtractAndCarve performs full read-only forensic extraction on dbPath + optional "<dbPath>-wal":
//   - If main dbPath is intact, resolves sqlite_master and reads live B-tree rows overlaid with -wal pages.
//   - Carves unallocated B-tree leaf gaps and freelist pages for deleted records.
//   - If main dbPath is 0-byte / truncated / corrupted, falls back to carving orphan -wal frames directly.
func ExtractAndCarve(dbPath string, targetTables []string) ([]RowRecord, *WALSnapshot, error) {
	walSnap, _ := ReadWAL(dbPath + "-wal")
	var walPages map[uint32][]byte
	if walSnap != nil {
		walPages = walSnap.Pages
	}

	var rows []RowRecord
	st, statErr := os.Stat(dbPath)
	if statErr == nil && st.Size() >= 100 {
		f, err := os.Open(dbPath)
		if err != nil {
			return nil, walSnap, err
		}
		defer f.Close()

		hdr, herr := ParseHeader(f, st.Size())
		if herr == nil {
			// Resolve schema from sqlite_master (rootPage=1).
			masterRows := readTableBTree(f, st.Size(), hdr, 1, "sqlite_master", walPages, make(map[uint32]bool), false)
			tableRoots := make(map[string]uint32)
			for _, mr := range masterRows {
				if len(mr.Values) >= 4 && mr.Values[0].String() == "table" {
					tName := mr.Values[1].String()
					tRoot := uint32(mr.Values[3].Int64)
					if tName != "" && tRoot > 0 {
						tableRoots[tName] = tRoot
					}
				}
			}

			wantSet := make(map[string]bool)
			for _, t := range targetTables {
				wantSet[t] = true
			}
			for tName, rootPg := range tableRoots {
				if len(wantSet) > 0 && !wantSet[tName] {
					continue
				}
				rows = append(rows, readTableBTree(f, st.Size(), hdr, rootPg, tName, walPages, make(map[uint32]bool), true)...)
			}
			// Carve SQLite freelist for deleted pages/records.
			rows = append(rows, CarveFreelist(f, st.Size(), hdr, walPages)...)
			return rows, walSnap, nil
		}
	}

	// Main DB is 0-byte/truncated/corrupt -> carve directly from orphan -wal frames!
	if walSnap != nil && len(walSnap.AllFrames) > 0 {
		synthHdr := DBHeader{
			PageSize:   walSnap.PageSize,
			UsableSize: walSnap.PageSize,
		}
		seenWALText := make(map[string]bool)
		for _, wf := range walSnap.AllFrames {
			if wf.PageNo == 1 {
				continue // skip page 1 header unless leaf 0x0D
			}
			if len(wf.Data) >= 12 && wf.Data[0] == 0x0D {
				cellCount := int(binary.BigEndian.Uint16(wf.Data[3:5]))
				if cellCount > 0 && 8+cellCount*2 <= len(wf.Data) {
					for i := 0; i < cellCount; i++ {
						cOff := int(binary.BigEndian.Uint16(wf.Data[8+i*2 : 10+i*2]))
						rowid, payload, ok := assembleLeafPayload(nil, 0, synthHdr, wf.Data, cOff, walPages)
						if !ok {
							continue
						}
						vals, recOK := DecodeRecord(payload)
						if !recOK {
							continue
						}
						k := firstUsefulText(vals)
						if k != "" {
							if seenWALText[k] {
								continue
							}
							seenWALText[k] = true
						}
						rows = append(rows, RowRecord{
							Page:    wf.PageNo,
							RowID:   rowid,
							Deleted: false,
							Source:  "orphan_wal",
							Values:  vals,
						})
					}
				}
			}
			for _, rec := range CarvePageRecords(wf.Data, wf.PageNo, "orphan_wal", 0) {
				k := firstUsefulText(rec.Values)
				if k != "" && !seenWALText[k] {
					seenWALText[k] = true
					rows = append(rows, rec)
				}
			}
		}
		return rows, walSnap, nil
	}

	return rows, walSnap, ErrEmptyDB
}
