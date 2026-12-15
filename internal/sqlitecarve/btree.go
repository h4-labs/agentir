package sqlitecarve

import (
	"encoding/binary"
	"io"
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
// or leaf slack) for plausible deleted SQLite records carrying printable UTF-8 text/JSON.
func CarvePageRecords(page []byte, pageNo uint32, source string, startOff int) []RowRecord {
	var out []RowRecord
	seenText := make(map[string]bool)

	for i := startOff; i < len(page)-6; i++ {
		hdrLen, off, ok := ReadVarint(page, i)
		if !ok || hdrLen < 2 || hdrLen > 64 || i+int(hdrLen) > len(page) {
			continue
		}
		// Require at least 2 plausible columns where at least 1 is useful printable text.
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
			serialTypes = append(serialTypes, st)
			dataBytes += sz
			cur = next
			if len(serialTypes) > 32 {
				valid = false
				break
			}
		}
		if !valid || int64(cur-i) != hdrLen || len(serialTypes) < 2 || dataBytes < 6 || i+int(hdrLen)+dataBytes > len(page) {
			continue
		}
		vals, recOK := DecodeRecord(page[i : i+int(hdrLen)+dataBytes])
		if !recOK {
			continue
		}
		// Verify at least one reasonably sized useful UTF-8 string exists.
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
		i += int(hdrLen) + dataBytes - 1
	}
	return out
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

func assembleLeafPayload(r io.ReaderAt, fileSize int64, hdr DBHeader, page []byte, cellOff int, walPages map[uint32][]byte) (int64, []byte, bool) {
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

	if off2+localLen > len(page) {
		return 0, nil, false
	}
	payload := make([]byte, 0, totalLen)
	payload = append(payload, page[off2:off2+localLen]...)

	if hasOverflow && off2+localLen+4 <= len(page) {
		ovPage := binary.BigEndian.Uint32(page[off2+localLen : off2+localLen+4])
		visited := 0
		for ovPage != 0 && len(payload) < int(totalLen) && visited < 4096 {
			visited++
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
			out = append(out, readTableBTree(r, fileSize, hdr, leftChild, tableName, walPages, seen, carveUnallocated)...)
		}
		rightChild := binary.BigEndian.Uint32(page[bhdrOff+8 : bhdrOff+12])
		out = append(out, readTableBTree(r, fileSize, hdr, rightChild, tableName, walPages, seen, carveUnallocated)...)

	case 0x0D: // Leaf table B-tree page
		ptrOff := bhdrOff + 8
		ptrEnd := ptrOff + cellCount*2
		for i := 0; i < cellCount; i++ {
			if ptrOff+i*2+2 > len(page) {
				break
			}
			cOff := int(binary.BigEndian.Uint16(page[ptrOff+i*2 : ptrOff+i*2+2]))
			rowid, payload, ok := assembleLeafPayload(r, fileSize, hdr, page, cOff, walPages)
			if !ok {
				continue
			}
			vals, recOK := DecodeRecord(payload)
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
			out = append(out, CarvePageRecords(page[:cellContentStart], rootPage, "unallocated", ptrEnd)...)
		}
	}
	return out
}
