package sqlitecarve

import (
	"encoding/binary"
	"io"
	"unicode"
)

// RowRecord represents a live or carved SQLite table row extracted read-only without CGO.
type RowRecord struct {
	Table   string  `json:"table,omitempty"`
	Page    uint32  `json:"page"`
	RowID   int64   `json:"rowid,omitempty"`
	Deleted bool    `json:"deleted"`
	Source  string  `json:"source"` // btree | unallocated | freelist | wal
	Values  []Value `json:"values"`
}

// CarvePageRecords scans an arbitrary binary SQLite page (freed, unallocated cell gap,
// or leaf slack) for plausible deleted UTF-8 SQLite records carrying printable text/JSON.
func CarvePageRecords(page []byte, pageNo uint32, source string, startOff int) []RowRecord {
	return CarvePageRecordsWithEncoding(page, pageNo, source, startOff, 1)
}

// CarvePageRecordsWithEncoding scans an arbitrary binary SQLite page honoring text encoding
// (1=UTF-8, 2=UTF-16LE, 3=UTF-16BE) and supports partial/overflow prefix record carving.
// It first performs a strict SQLite leaf-cell invariant pass (payload_len == hdrLen + dataBytes)
// to prevent false-positive ASCII alignments from splitting fields or skipping real rows.
func CarvePageRecordsWithEncoding(page []byte, pageNo uint32, source string, startOff int, encoding uint32) []RowRecord {
	var out []RowRecord
	seenText := make(map[string]bool)

	// Pass 1: Strict leaf-cell carving: [payload_len varint][rowid varint][record header + payload].
	for i := startOff; i < len(page)-6; i++ {
		payloadLen, off1, ok := ReadVarint(page, i)
		if !ok || payloadLen < 8 || payloadLen > int64(len(page)) {
			continue
		}
		rowid, recStart, ok := ReadVarint(page, off1)
		if !ok || rowid < 0 || recStart+2 >= len(page) {
			continue
		}
		recEnd := recStart + int(payloadLen)
		if recEnd > len(page) {
			continue
		}
		hdrLen, offH, ok := ReadVarint(page, recStart)
		if !ok || hdrLen < 2 || hdrLen > 64 || recStart+int(hdrLen) > recEnd {
			continue
		}
		cur := offH
		var serialTypes []int64
		valid := true
		dataBytes := 0
		for int64(cur-recStart) < hdrLen {
			st, next, ok := ReadVarint(page, cur)
			if !ok {
				valid = false
				break
			}
			sz, szOK := serialTypeSize(st)
			if !szOK || sz > int(payloadLen)-dataBytes {
				valid = false
				break
			}
			serialTypes = append(serialTypes, st)
			dataBytes += sz
			cur = next
			if len(serialTypes) > 32 {
				valid = false
				break
			}
		}
		if !valid || int64(cur-recStart) != hdrLen || int64(hdrLen)+int64(dataBytes) != payloadLen || len(serialTypes) < 2 {
			continue
		}
		vals, recOK := DecodeRecordWithEncoding(page[recStart:recEnd], encoding)
		if !recOK {
			continue
		}
		bestStr := ""
		for _, v := range vals {
			s := v.String()
			if len(s) > len(bestStr) && isForensicUsefulText(s) {
				bestStr = s
			}
		}
		if bestStr == "" || seenText[bestStr] {
			continue
		}
		seenText[bestStr] = true
		out = append(out, RowRecord{
			Page:    pageNo,
			RowID:   rowid,
			Deleted: true,
			Source:  source,
			Values:  vals,
		})
		i = recEnd - 1
	}
	// Pass 2: Fallback record-header scan (handles freeblocks whose first 4 bytes were overwritten
	// and partial/overflow deleted records). Always run Pass 2 and dedupe by seenText so mixed
	// pages with both intact and freeblock-overwritten deleted rows do not drop Pass 2 hits.
	for i := startOff; i < len(page)-6; i++ {
		hdrLen, off, ok := ReadVarint(page, i)
		if !ok || hdrLen < 2 || hdrLen > 64 || i+int(hdrLen) > len(page) {
			continue
		}
		cur := off
		var serialTypes []int64
		valid := true
		dataBytes := 0
		for int64(cur-i) < hdrLen {
			st, next, ok := ReadVarint(page, cur)
			if !ok {
				valid = false
				break
			}
			sz, szOK := serialTypeSize(st)
			if !szOK {
				valid = false
				break
			}
			if dataBytes > len(page) || sz > len(page) {
				valid = false
				break
			}
			serialTypes = append(serialTypes, st)
			dataBytes += sz
			cur = next
			if len(serialTypes) > 32 {
				valid = false
				break
			}
		}
		if !valid || int64(cur-i) != hdrLen || len(serialTypes) < 2 || dataBytes < 6 {
			continue
		}
		end := i + int(hdrLen) + dataBytes
		isTruncated := end > len(page)
		var vals []Value
		var recOK bool
		if !isTruncated {
			vals, recOK = DecodeRecordWithEncoding(page[i:end], encoding)
		} else {
			// Overflow / truncated deleted record: recover prefix columns within page boundary.
			vals, recOK = DecodeRecordPartialWithEncoding(page[i:], encoding)
		}
		if !recOK {
			continue
		}
		// Reject false-positive varint alignments whose blob column swallows page slack
		// (long zero runs) or multiple subsequent deleted cells.
		hasPaddingBlob := false
		for _, v := range vals {
			if v.Kind == "blob" && len(v.Blob) >= 16 {
				zeros := 0
				for _, b := range v.Blob {
					if b == 0 {
						zeros++
					}
				}
				if zeros*2 >= len(v.Blob) {
					hasPaddingBlob = true
					break
				}
			}
		}
		if hasPaddingBlob {
			continue
		}
		bestStr := ""
		for _, v := range vals {
			s := v.String()
			if len(s) > len(bestStr) && isForensicUsefulText(s) {
				bestStr = s
			}
		}
		if bestStr == "" {
			continue
		}
		if seenText[bestStr] {
			continue
		}
		seenText[bestStr] = true
		out = append(out, RowRecord{
			Page:    pageNo,
			Deleted: true,
			Source:  source,
			Values:  vals,
		})
		// Only jump forward for complete in-page records so a truncated/false-positive
		// length varint never skips subsequent deleted rows on the same page.
		if !isTruncated {
			i = end - 1
		}
	}
	return out
}

func carveFreeblockTextFallback(body []byte, pageNo uint32, source string, encoding uint32) []RowRecord {
	var text string
	if encoding == 2 || encoding == 3 {
		decoded := decodeSQLiteText(body, encoding)
		if isForensicUsefulText(decoded) {
			text = decoded
		}
	}
	if text == "" {
		var out []RowRecord
		seen := make(map[string]bool)
		var cur []rune
		flush := func() {
			if len(cur) < 8 {
				cur = cur[:0]
				return
			}
			cand := string(cur)
			cur = cur[:0]
			if !isForensicUsefulText(cand) || seen[cand] {
				return
			}
			alnum := 0
			for _, r := range cand {
				if unicode.IsLetter(r) || unicode.IsDigit(r) {
					alnum++
				}
			}
			if alnum < 5 {
				return
			}
			seen[cand] = true
			out = append(out, RowRecord{
				Page:    pageNo,
				Deleted: true,
				Source:  source,
				Values:  []Value{{Kind: "text", Text: cand}},
			})
		}
		for _, b := range body {
			if b >= 0x20 && b <= 0x7e || b == '\t' || b == '\n' {
				cur = append(cur, rune(b))
			} else {
				flush()
			}
		}
		flush()
		return out
	}
	return []RowRecord{{
		Page:    pageNo,
		Deleted: true,
		Source:  source,
		Values:  []Value{{Kind: "text", Text: text}},
	}}
}

func readPage(r io.ReaderAt, fileSize int64, pageNo uint32, pageSize int, walPages map[uint32][]byte) ([]byte, string, bool) {
	if walPages != nil {
		if wp, ok := walPages[pageNo]; ok && len(wp) == pageSize {
			return wp, "wal", true
		}
	}
	if pageNo == 0 || r == nil || pageSize <= 0 {
		return nil, "", false
	}
	off := int64(pageNo-1) * int64(pageSize)
	if off < 0 || off >= fileSize {
		return nil, "", false
	}
	buf := make([]byte, pageSize)
	n, err := r.ReadAt(buf, off)
	if err != nil && err != io.EOF {
		return nil, "", false
	}
	if n < 12 {
		return nil, "", false
	}
	return buf[:n], "btree", true
}

type overflowBudget struct {
	remBytes int64
	seen     map[uint32]bool
}

func newOverflowBudget() *overflowBudget {
	return &overflowBudget{
		remBytes: 64 * 1024 * 1024,
		seen:     make(map[uint32]bool),
	}
}

func assembleLeafPayload(r io.ReaderAt, fileSize int64, hdr DBHeader, page []byte, cellOff int, walPages map[uint32][]byte) (int64, []byte, bool) {
	return assembleLeafPayloadBudget(r, fileSize, hdr, page, cellOff, walPages, nil)
}

func assembleLeafPayloadBudget(r io.ReaderAt, fileSize int64, hdr DBHeader, page []byte, cellOff int, walPages map[uint32][]byte, budget *overflowBudget) (int64, []byte, bool) {
	if cellOff < 0 || cellOff >= len(page) {
		return 0, nil, false
	}
	totalLen, off1, ok := ReadVarint(page, cellOff)
	if !ok || totalLen <= 0 || totalLen > 64*1024*1024 {
		return 0, nil, false
	}
	rowid, off2, ok := ReadVarint(page, off1)
	if !ok {
		return 0, nil, false
	}

	u := hdr.UsableSize
	if u < 480 {
		u = hdr.PageSize
	}
	maxLocal := u - 35
	minLocal := ((u - 12) * 32 / 255) - 23
	localLen := int(totalLen)
	hasOverflow := false
	if int(totalLen) > maxLocal {
		k := minLocal + ((int(totalLen) - minLocal) % (u - 4))
		if k <= maxLocal {
			localLen = k
		} else {
			localLen = minLocal
		}
		hasOverflow = true
	}

	if localLen < 0 || off2+localLen > len(page) {
		return 0, nil, false
	}
	initCap := localLen
	if hasOverflow && int(totalLen) > localLen && int(totalLen) <= localLen+64*1024 {
		initCap = int(totalLen)
	}
	payload := make([]byte, 0, initCap)
	payload = append(payload, page[off2:off2+localLen]...)

	if hasOverflow && off2+localLen+4 <= len(page) {
		ovPage := binary.BigEndian.Uint32(page[off2+localLen : off2+localLen+4])
		visitedPages := make(map[uint32]bool)
		for ovPage != 0 && len(payload) < int(totalLen) && len(visitedPages) < 4096 {
			if visitedPages[ovPage] || (budget != nil && budget.seen[ovPage]) {
				break
			}
			visitedPages[ovPage] = true
			if budget != nil {
				budget.seen[ovPage] = true
			}
			pBytes, _, ok := readPage(r, fileSize, ovPage, hdr.PageSize, walPages)
			if !ok || len(pBytes) < 4 {
				break
			}
			nextOv := binary.BigEndian.Uint32(pBytes[0:4])
			rem := int(totalLen) - len(payload)
			avail := len(pBytes) - 4
			if avail > u-4 {
				avail = u - 4
			}
			if rem < avail {
				avail = rem
			}
			if budget != nil {
				if int64(avail) > budget.remBytes {
					break
				}
				budget.remBytes -= int64(avail)
			}
			payload = append(payload, pBytes[4:4+avail]...)
			ovPage = nextOv
		}
	}

	if len(payload) != int(totalLen) {
		return 0, nil, false
	}
	return rowid, payload, true
}

func readTableBTree(
	r io.ReaderAt,
	fileSize int64,
	hdr DBHeader,
	rootPage uint32,
	tableName string,
	walPages map[uint32][]byte,
	seen map[uint32]bool,
	carveUnallocated bool,
) []RowRecord {
	return readTableBTreeBudget(r, fileSize, hdr, rootPage, tableName, walPages, seen, carveUnallocated, newOverflowBudget())
}

func readTableBTreeBudget(
	r io.ReaderAt,
	fileSize int64,
	hdr DBHeader,
	rootPage uint32,
	tableName string,
	walPages map[uint32][]byte,
	seen map[uint32]bool,
	carveUnallocated bool,
	budget *overflowBudget,
) []RowRecord {
	if rootPage == 0 || seen[rootPage] {
		return nil
	}
	seen[rootPage] = true

	page, srcTag, ok := readPage(r, fileSize, rootPage, hdr.PageSize, walPages)
	if !ok {
		return nil
	}

	bhdrOff := 0
	if rootPage == 1 {
		bhdrOff = 100
	}
	if bhdrOff+8 > len(page) {
		return nil
	}
	ptype := page[bhdrOff]
	cellCount := int(binary.BigEndian.Uint16(page[bhdrOff+3 : bhdrOff+5]))
	cellContentStart := int(binary.BigEndian.Uint16(page[bhdrOff+5 : bhdrOff+7]))
	if cellContentStart == 0 {
		cellContentStart = hdr.PageSize
	}

	var out []RowRecord
	switch ptype {
	case 0x05: // Interior table B-tree page
		if bhdrOff+12 > len(page) {
			return nil
		}
		ptrOff := bhdrOff + 12
		for i := 0; i < cellCount; i++ {
			if ptrOff+i*2+2 > len(page) {
				break
			}
			cOff := int(binary.BigEndian.Uint16(page[ptrOff+i*2 : ptrOff+i*2+2]))
			if cOff+4 > len(page) {
				continue
			}
			leftChild := binary.BigEndian.Uint32(page[cOff : cOff+4])
			out = append(out, readTableBTreeBudget(r, fileSize, hdr, leftChild, tableName, walPages, seen, carveUnallocated, budget)...)
		}
		rightChild := binary.BigEndian.Uint32(page[bhdrOff+8 : bhdrOff+12])
		out = append(out, readTableBTreeBudget(r, fileSize, hdr, rightChild, tableName, walPages, seen, carveUnallocated, budget)...)

	case 0x0D: // Leaf table B-tree page
		ptrOff := bhdrOff + 8
		ptrEnd := ptrOff + cellCount*2
		for i := 0; i < cellCount; i++ {
			if ptrOff+i*2+2 > len(page) {
				break
			}
			cOff := int(binary.BigEndian.Uint16(page[ptrOff+i*2 : ptrOff+i*2+2]))
			rowid, payload, ok := assembleLeafPayloadBudget(r, fileSize, hdr, page, cOff, walPages, budget)
			if !ok {
				continue
			}
			vals, recOK := DecodeRecordWithEncoding(payload, hdr.TextEncoding)
			if !recOK {
				continue
			}
			out = append(out, RowRecord{
				Table:   tableName,
				Page:    rootPage,
				RowID:   rowid,
				Deleted: false,
				Source:  srcTag,
				Values:  vals,
			})
		}
		if carveUnallocated && cellContentStart > ptrEnd && cellContentStart <= len(page) {
			// Scan unallocated/deleted gap between pointer array and active cell heap.
			out = append(out, CarvePageRecordsWithEncoding(page[:cellContentStart], rootPage, "unallocated", ptrEnd, hdr.TextEncoding)...)
		}
		if carveUnallocated && bhdrOff+3 <= len(page) {
			// Walk SQLite intra-page freeblock chain for in-place deleted rows without VACUUM.
			fbOff := int(binary.BigEndian.Uint16(page[bhdrOff+1 : bhdrOff+3]))
			visitedFB := make(map[int]bool)
			for fbOff >= bhdrOff+8 && fbOff+4 <= len(page) && !visitedFB[fbOff] && len(visitedFB) < 2048 {
				visitedFB[fbOff] = true
				nextFB := int(binary.BigEndian.Uint16(page[fbOff : fbOff+2]))
				fbSize := int(binary.BigEndian.Uint16(page[fbOff+2 : fbOff+4]))
				if fbSize >= 6 {
					fbEnd := fbOff + fbSize
					if fbEnd > len(page) {
						fbEnd = len(page)
					}
					fbRecs := CarvePageRecordsWithEncoding(page[:fbEnd], rootPage, "freeblock", fbOff+4, hdr.TextEncoding)
					if len(fbRecs) == 0 {
						fbRecs = carveFreeblockTextFallback(page[fbOff+4:fbEnd], rootPage, "freeblock", hdr.TextEncoding)
					}
					out = append(out, fbRecs...)
				}
				fbOff = nextFB
			}
		}

	case 0x02: // Interior index B-tree page (WITHOUT ROWID tables & secondary indexes)
		if bhdrOff+12 > len(page) {
			return nil
		}
		ptrOff := bhdrOff + 12
		for i := 0; i < cellCount; i++ {
			if ptrOff+i*2+2 > len(page) {
				break
			}
			cOff := int(binary.BigEndian.Uint16(page[ptrOff+i*2 : ptrOff+i*2+2]))
			if cOff+4 > len(page) {
				continue
			}
			leftChild := binary.BigEndian.Uint32(page[cOff : cOff+4])
			out = append(out, readTableBTreeBudget(r, fileSize, hdr, leftChild, tableName, walPages, seen, carveUnallocated, budget)...)
		}
		rightChild := binary.BigEndian.Uint32(page[bhdrOff+8 : bhdrOff+12])
		out = append(out, readTableBTreeBudget(r, fileSize, hdr, rightChild, tableName, walPages, seen, carveUnallocated, budget)...)

	case 0x0A: // Leaf index B-tree page (WITHOUT ROWID rows & index key residues: [payload_len][record])
		ptrOff := bhdrOff + 8
		ptrEnd := ptrOff + cellCount*2
		for i := 0; i < cellCount; i++ {
			if ptrOff+i*2+2 > len(page) {
				break
			}
			cOff := int(binary.BigEndian.Uint16(page[ptrOff+i*2 : ptrOff+i*2+2]))
			payload, ok := assembleIndexPayloadBudget(r, fileSize, hdr, page, cOff, walPages, budget)
			if !ok {
				continue
			}
			vals, recOK := DecodeRecordWithEncoding(payload, hdr.TextEncoding)
			if !recOK {
				continue
			}
			out = append(out, RowRecord{
				Table:   tableName,
				Page:    rootPage,
				Deleted: false,
				Source:  srcTag,
				Values:  vals,
			})
		}
		if carveUnallocated && cellContentStart > ptrEnd && cellContentStart <= len(page) {
			out = append(out, CarvePageRecordsWithEncoding(page[:cellContentStart], rootPage, "unallocated", ptrEnd, hdr.TextEncoding)...)
		}
		if carveUnallocated && bhdrOff+3 <= len(page) {
			fbOff := int(binary.BigEndian.Uint16(page[bhdrOff+1 : bhdrOff+3]))
			visitedFB := make(map[int]bool)
			for fbOff >= bhdrOff+8 && fbOff+4 <= len(page) && !visitedFB[fbOff] && len(visitedFB) < 2048 {
				visitedFB[fbOff] = true
				nextFB := int(binary.BigEndian.Uint16(page[fbOff : fbOff+2]))
				fbSize := int(binary.BigEndian.Uint16(page[fbOff+2 : fbOff+4]))
				if fbSize >= 6 {
					fbEnd := fbOff + fbSize
					if fbEnd > len(page) {
						fbEnd = len(page)
					}
					fbRecs := CarvePageRecordsWithEncoding(page[:fbEnd], rootPage, "freeblock", fbOff+4, hdr.TextEncoding)
					if len(fbRecs) == 0 {
						fbRecs = carveFreeblockTextFallback(page[fbOff+4:fbEnd], rootPage, "freeblock", hdr.TextEncoding)
					}
					out = append(out, fbRecs...)
				}
				fbOff = nextFB
			}
		}
	}
	return out
}

func assembleIndexPayload(r io.ReaderAt, fileSize int64, hdr DBHeader, page []byte, cellOff int, walPages map[uint32][]byte) ([]byte, bool) {
	return assembleIndexPayloadBudget(r, fileSize, hdr, page, cellOff, walPages, nil)
}

func assembleIndexPayloadBudget(r io.ReaderAt, fileSize int64, hdr DBHeader, page []byte, cellOff int, walPages map[uint32][]byte, budget *overflowBudget) ([]byte, bool) {
	if cellOff < 0 || cellOff >= len(page) {
		return nil, false
	}
	totalLen, off1, ok := ReadVarint(page, cellOff)
	if !ok || totalLen <= 0 || totalLen > 64*1024*1024 {
		return nil, false
	}
	u := hdr.UsableSize
	if u < 480 {
		u = hdr.PageSize
	}
	// SQLite index B-tree payload spill formula (fileformat2.html#b_tree_pages):
	// X = ((U-12)*64/255)-23, M = ((U-12)*32/255)-23
	x := ((u - 12) * 64 / 255) - 23
	localLen := int(totalLen)
	hasOverflow := false
	if totalLen > int64(x) {
		m := ((u - 12) * 32 / 255) - 23
		k := m + ((int(totalLen) - m) % (u - 4))
		if k <= x {
			localLen = k
		} else {
			localLen = m
		}
		hasOverflow = true
	}
	if localLen < 0 || off1+localLen > len(page) {
		return nil, false
	}
	if hasOverflow && off1+localLen+4 > len(page) {
		return nil, false
	}
	// Avoid eager 64 MiB allocation when a crafted overflow record lacks an overflow chain.
	payload := make([]byte, localLen)
	copy(payload, page[off1:off1+localLen])
	if hasOverflow {
		ovPage := binary.BigEndian.Uint32(page[off1+localLen : off1+localLen+4])
		visitedPages := make(map[uint32]bool)
		for ovPage != 0 && len(payload) < int(totalLen) && len(visitedPages) < 4096 {
			if visitedPages[ovPage] || (budget != nil && budget.seen[ovPage]) {
				break
			}
			visitedPages[ovPage] = true
			if budget != nil {
				budget.seen[ovPage] = true
			}
			pBytes, _, ok := readPage(r, fileSize, ovPage, hdr.PageSize, walPages)
			if !ok || len(pBytes) < 4 {
				break
			}
			nextOv := binary.BigEndian.Uint32(pBytes[0:4])
			rem := int(totalLen) - len(payload)
			avail := len(pBytes) - 4
			if avail > u-4 {
				avail = u - 4
			}
			if rem < avail {
				avail = rem
			}
			if budget != nil {
				if int64(avail) > budget.remBytes {
					break
				}
				budget.remBytes -= int64(avail)
			}
			payload = append(payload, pBytes[4:4+avail]...)
			ovPage = nextOv
		}
	}
	if len(payload) != int(totalLen) {
		return nil, false
	}
	return payload, true
}
