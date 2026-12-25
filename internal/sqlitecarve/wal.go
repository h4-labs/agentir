package sqlitecarve

import (
	"encoding/binary"
	"fmt"
	"io"
	"math"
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
	Salt1      uint32
	Salt2      uint32
	ValidHdr   bool
	Pages      map[uint32][]byte // latest committed, salt+checksum-valid WAL frame per page number
	AllFrames  []WALFrame
}

type WALFrame struct {
	PageNo     uint32
	CommitSize uint32
	SaltValid  bool
	CksumValid bool
	Committed  bool
	Data       []byte
}

// walChecksum implements SQLite3's running cumulative WAL checksum (fileformat2.html#walformat).
func walChecksum(buf []byte, s1, s2 uint32, littleEndian bool) (uint32, uint32) {
	for i := 0; i+8 <= len(buf); i += 8 {
		var w0, w1 uint32
		if littleEndian {
			w0 = binary.LittleEndian.Uint32(buf[i : i+4])
			w1 = binary.LittleEndian.Uint32(buf[i+4 : i+8])
		} else {
			w0 = binary.BigEndian.Uint32(buf[i : i+4])
			w1 = binary.BigEndian.Uint32(buf[i+4 : i+8])
		}
		s1 += w0 + s2
		s2 += w1 + s1
	}
	return s1, s2
}

// ReadWAL parses an entire SQLite3 -wal sidecar read-only without needing the main DB file.
// Only frames that match the current WAL header salts, pass the cumulative checksum chain,
// and close a transaction (commitSz > 0) are placed into snap.Pages for live B-tree overlay;
// stale-salt, checksum-failed, and uncommitted frames remain in AllFrames for historical carving.
func ReadWAL(walPath string) (*WALSnapshot, error) {
	b, err := readBoundedFile(walPath, maxSidecarBytes)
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
	littleEndian := magic == walMagicLE
	pageSize := int(binary.BigEndian.Uint32(b[8:12]))
	if pageSize < 512 || pageSize > 65536 || (pageSize&(pageSize-1)) != 0 {
		return nil, fmt.Errorf("sqlitecarve: invalid WAL page size %d", pageSize)
	}

	hdrSalt1 := binary.BigEndian.Uint32(b[16:20])
	hdrSalt2 := binary.BigEndian.Uint32(b[20:24])
	hdrCk1 := binary.BigEndian.Uint32(b[24:28])
	hdrCk2 := binary.BigEndian.Uint32(b[28:32])
	calcS1, calcS2 := walChecksum(b[0:24], 0, 0, littleEndian)
	validHdr := (calcS1 == hdrCk1 && calcS2 == hdrCk2)

	snap := &WALSnapshot{
		PageSize: pageSize,
		Salt1:    hdrSalt1,
		Salt2:    hdrSalt2,
		ValidHdr: validHdr,
		Pages:    make(map[uint32][]byte),
	}

	stride := 24 + pageSize
	off := 32
	s1, s2 := hdrCk1, hdrCk2
	chainAlive := validHdr
	var pending []int
	pendingPages := make(map[uint32][]byte)

	for off+stride <= len(b) {
		pgNo := binary.BigEndian.Uint32(b[off : off+4])
		commitSz := binary.BigEndian.Uint32(b[off+4 : off+8])
		fSalt1 := binary.BigEndian.Uint32(b[off+8 : off+12])
		fSalt2 := binary.BigEndian.Uint32(b[off+12 : off+16])
		fCk1 := binary.BigEndian.Uint32(b[off+16 : off+20])
		fCk2 := binary.BigEndian.Uint32(b[off+20 : off+24])

		pgData := make([]byte, pageSize)
		copy(pgData, b[off+24:off+stride])

		saltValid := (fSalt1 == hdrSalt1 && fSalt2 == hdrSalt2)
		ckValid := false
		if chainAlive && saltValid {
			ns1, ns2 := walChecksum(b[off:off+8], s1, s2, littleEndian)
			ns1, ns2 = walChecksum(pgData, ns1, ns2, littleEndian)
			if ns1 == fCk1 && ns2 == fCk2 {
				ckValid = true
				s1, s2 = ns1, ns2
			} else {
				chainAlive = false
			}
		} else if !saltValid {
			chainAlive = false
		}

		idx := len(snap.AllFrames)
		snap.FrameCount++
		snap.AllFrames = append(snap.AllFrames, WALFrame{
			PageNo:     pgNo,
			CommitSize: commitSz,
			SaltValid:  saltValid,
			CksumValid: ckValid,
			Data:       pgData,
		})

		if chainAlive && saltValid && ckValid && pgNo > 0 {
			pending = append(pending, idx)
			pendingPages[pgNo] = pgData
			if commitSz > 0 {
				for _, pi := range pending {
					snap.AllFrames[pi].Committed = true
				}
				for k, v := range pendingPages {
					if k <= commitSz {
						snap.Pages[k] = v
					}
				}
				for k := range snap.Pages {
					if k > commitSz {
						delete(snap.Pages, k)
					}
				}
				pending = pending[:0]
				clear(pendingPages)
			}
		}
		off += stride
	}
	return snap, nil
}

// ExtractAndCarve performs full read-only forensic extraction on dbPath + optional "<dbPath>-wal":
//   - If main dbPath is intact, resolves sqlite_master and reads live B-tree rows overlaid with valid committed -wal pages.
//   - Carves unallocated B-tree leaf gaps and freelist pages for deleted records.
//   - Walks all WAL frames (including stale-salt, uncommitted, and overwritten frames) as wal_history.
//   - If main dbPath is 0-byte / truncated / corrupted, falls back to carving orphan -wal frames (UTF-8 and UTF-16LE).
func ExtractAndCarve(dbPath string, targetTables []string) ([]RowRecord, *WALSnapshot, error) {
	walSnap, walErr := ReadWAL(dbPath + "-wal")
	var walPages map[uint32][]byte
	if walSnap != nil {
		walPages = walSnap.Pages
	}
	// If -wal exists on disk and failed to parse, record the error so callers (e.g. attest)
	// can fail closed instead of silently reporting CLEAN on a corrupt WAL sidecar.
	var sidecarErr error
	if walErr != nil && !os.IsNotExist(walErr) {
		sidecarErr = fmt.Errorf("wal sidecar %s-wal: %w", dbPath, walErr)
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
				if len(mr.Values) >= 4 && mr.Values[0].String() == "table" && mr.Values[3].Kind == "int" {
					tName := mr.Values[1].String()
					rootVal := mr.Values[3].Int64
					if tName != "" && rootVal > 0 && rootVal <= math.MaxUint32 {
						tableRoots[tName] = uint32(rootVal)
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
			rows = append(rows, CarveFreelist(f, st.Size(), hdr, walPages)...)
			liveText := make(map[string]bool)
			for _, r := range rows {
				if k := firstUsefulText(r.Values); k != "" {
					liveText[k] = true
				}
			}
			if walSnap != nil && len(walSnap.AllFrames) > 0 {
				walHist := carveHistoricalWALFrames(f, st.Size(), hdr.ReservedBytes, walSnap, hdr.TextEncoding, liveText)
				for _, r := range walHist {
					if k := firstUsefulText(r.Values); k != "" {
						liveText[k] = true
					}
				}
				rows = append(rows, walHist...)
			}
			rows = append(rows, CarveRollbackJournal(dbPath+"-journal", hdr.PageSize, hdr.TextEncoding, liveText)...)
			return rows, walSnap, sidecarErr
		}
	}

	// Main DB is 0-byte/truncated/corrupt -> carve directly from orphan -wal frames (UTF-8, or UTF-16LE fallback only when UTF-8 yields nothing and frame bytes look UTF-16LE) or -journal.
	liveText := make(map[string]bool)
	if walSnap != nil && len(walSnap.AllFrames) > 0 {
		utf8Rows := carveHistoricalWALFrames(nil, 0, 0, walSnap, 1, nil)
		for _, r := range utf8Rows {
			if k := firstUsefulText(r.Values); k != "" {
				liveText[k] = true
			}
			rows = append(rows, r)
		}
		if len(utf8Rows) == 0 && walLooksUTF16LE(walSnap.AllFrames) {
			for _, r := range carveHistoricalWALFrames(nil, 0, 0, walSnap, 2, liveText) {
				if k := firstUsefulText(r.Values); k != "" {
					liveText[k] = true
				}
				rows = append(rows, r)
			}
		}
	}
	fallbackPg := 4096
	if walSnap != nil && isValidPowerOfTwo(walSnap.PageSize, 512, 65536) {
		fallbackPg = walSnap.PageSize
	}
	rows = append(rows, CarveRollbackJournal(dbPath+"-journal", fallbackPg, 1, liveText)...)
	if len(rows) > 0 || (walSnap != nil && len(walSnap.AllFrames) > 0) {
		return rows, walSnap, sidecarErr
	}
	if sidecarErr != nil {
		return rows, walSnap, sidecarErr
	}
	return rows, walSnap, ErrEmptyDB
}

// walLooksUTF16LE checks whether orphan WAL frames contain meaningful runs of
// ASCII-range UTF-16LE pairs (printable byte followed by 0x00), preventing UTF-8
// frames from being re-decoded into bogus CJK/bidi runes when the main DB header is gone.
func walLooksUTF16LE(frames []WALFrame) bool {
	pairs := 0
	for _, wf := range frames {
		run := 0
		for i := 0; i+1 < len(wf.Data); i += 2 {
			if wf.Data[i] >= 0x20 && wf.Data[i] <= 0x7e && wf.Data[i+1] == 0x00 {
				run++
				if run >= 6 {
					pairs++
					if pairs >= 2 {
						return true
					}
					run = 0
				}
			} else {
				run = 0
			}
		}
	}
	return false
}

func carveHistoricalWALFrames(dbReader io.ReaderAt, dbSize int64, reserved int, walSnap *WALSnapshot, encoding uint32, skipTexts map[string]bool) []RowRecord {
	var out []RowRecord
	usable := walSnap.PageSize - reserved
	if usable < 480 {
		usable = walSnap.PageSize
	}
	synthHdr := DBHeader{
		PageSize:      walSnap.PageSize,
		ReservedBytes: reserved,
		UsableSize:    usable,
		TextEncoding:  encoding,
	}
	seenWALText := make(map[string]bool)
	for k := range skipTexts {
		seenWALText[k] = true
	}
	srcName := "orphan_wal"
	if skipTexts != nil {
		srcName = "wal_history"
	}

	for _, wf := range walSnap.AllFrames {
		bhdrOff := 0
		if wf.PageNo == 1 {
			bhdrOff = 100
		}
		if len(wf.Data) >= bhdrOff+12 && (wf.Data[bhdrOff] == 0x0D || wf.Data[bhdrOff] == 0x0A) {
			isIndex := wf.Data[bhdrOff] == 0x0A
			cellCount := int(binary.BigEndian.Uint16(wf.Data[bhdrOff+3 : bhdrOff+5]))
			ptrOff := bhdrOff + 8
			if cellCount > 0 && ptrOff+cellCount*2 <= len(wf.Data) {
				for i := 0; i < cellCount; i++ {
					cOff := int(binary.BigEndian.Uint16(wf.Data[ptrOff+i*2 : ptrOff+i*2+2]))
					var (
						rowid   int64
						payload []byte
						ok      bool
					)
					if isIndex {
						payload, ok = assembleIndexPayload(dbReader, dbSize, synthHdr, wf.Data, cOff, walSnap.Pages)
					} else {
						rowid, payload, ok = assembleLeafPayload(dbReader, dbSize, synthHdr, wf.Data, cOff, walSnap.Pages)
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
						if seenWALText[k] {
							continue
						}
						seenWALText[k] = true
					}
					out = append(out, RowRecord{
						Page:    wf.PageNo,
						RowID:   rowid,
						Deleted: true,
						Source:  srcName,
						Values:  vals,
					})
				}
			}
		}
		for _, rec := range CarvePageRecordsWithEncoding(wf.Data, wf.PageNo, srcName, bhdrOff, encoding) {
			k := firstUsefulText(rec.Values)
			if k != "" && !seenWALText[k] {
				seenWALText[k] = true
				out = append(out, rec)
			}
		}
	}
	return out
}
