package sqlitecarve

import (
	"encoding/binary"
	"io"
)

// CarveFreelist traverses SQLite3 freelist trunk and leaf pages to recover deleted
// records that remain intact after SQL DELETE operations.
func CarveFreelist(r io.ReaderAt, fileSize int64, hdr DBHeader, walPages map[uint32][]byte) []RowRecord {
	if hdr.FirstFreelistPage == 0 || hdr.PageSize == 0 {
		return nil
	}
	var out []RowRecord
	visitedTrunk := make(map[uint32]bool)
	visitedLeaf := make(map[uint32]bool)

	trunkNo := hdr.FirstFreelistPage
	for trunkNo != 0 && !visitedTrunk[trunkNo] && len(visitedTrunk) < 4096 {
		visitedTrunk[trunkNo] = true
		page, _, ok := readPage(r, fileSize, trunkNo, hdr.PageSize, walPages)
		if !ok || len(page) < 8 {
			break
		}
		nextTrunk := binary.BigEndian.Uint32(page[0:4])
		leafCount := binary.BigEndian.Uint32(page[4:8])
		maxEntries := uint32((len(page) - 8) / 4)
		if leafCount > maxEntries {
			leafCount = maxEntries
		}

		for i := uint32(0); i < leafCount; i++ {
			off := 8 + int(i)*4
			leafNo := binary.BigEndian.Uint32(page[off : off+4])
			if leafNo == 0 || visitedLeaf[leafNo] {
				continue
			}
			visitedLeaf[leafNo] = true
			fpage, _, fok := readPage(r, fileSize, leafNo, hdr.PageSize, walPages)
			if !fok {
				continue
			}
			out = append(out, carveFreedOrLeafPage(r, fileSize, hdr, fpage, leafNo, "freelist", walPages)...)
		}
		// Trunk page unused tail after the leaf-pointer array frequently retains deleted row slack.
		slackOff := 8 + int(leafCount)*4
		if slackOff < len(page) {
			out = append(out, CarvePageRecordsWithEncoding(page, trunkNo, "freelist_trunk_slack", slackOff, hdr.TextEncoding)...)
		}
		trunkNo = nextTrunk
	}
	return out
}

func carveFreedOrLeafPage(r io.ReaderAt, fileSize int64, hdr DBHeader, page []byte, pageNo uint32, src string, walPages map[uint32][]byte) []RowRecord {
	var out []RowRecord
	seenPayload := make(map[string]bool)

	// If freed page still preserves B-Tree leaf header 0x0D (table) or 0x0A (index), extract structured cells first.
	if len(page) >= 12 && (page[0] == 0x0D || page[0] == 0x0A) {
		isIndex := page[0] == 0x0A
		cellCount := int(binary.BigEndian.Uint16(page[3:5]))
		if cellCount > 0 && cellCount < len(page)/2 && 8+cellCount*2 <= len(page) {
			for i := 0; i < cellCount; i++ {
				cOff := int(binary.BigEndian.Uint16(page[8+i*2 : 10+i*2]))
				var (
					rowid   int64
					payload []byte
					ok      bool
				)
				if isIndex {
					payload, ok = assembleIndexPayload(r, fileSize, hdr, page, cOff, walPages)
				} else {
					rowid, payload, ok = assembleLeafPayload(r, fileSize, hdr, page, cOff, walPages)
				}
				if !ok {
					continue
				}
				vals, recOK := DecodeRecordWithEncoding(payload, hdr.TextEncoding)
				if !recOK {
					continue
				}
				key := firstUsefulText(vals)
				if key != "" {
					seenPayload[key] = true
				}
				out = append(out, RowRecord{
					Page:    pageNo,
					RowID:   rowid,
					Deleted: true,
					Source:  src,
					Values:  vals,
				})
			}
		}
	}

	// Slide across raw page bytes for unlinked/overwritten deleted SQLite records.
	for _, rec := range CarvePageRecordsWithEncoding(page, pageNo, src, 0, hdr.TextEncoding) {
		k := firstUsefulText(rec.Values)
		if k != "" && seenPayload[k] {
			continue
		}
		if k != "" {
			seenPayload[k] = true
		}
		out = append(out, rec)
	}
	return out
}

func firstUsefulText(vals []Value) string {
	best := ""
	for _, v := range vals {
		if s := v.String(); len(s) > len(best) {
			best = s
		}
	}
	return best
}
