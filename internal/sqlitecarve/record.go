package sqlitecarve

import (
	"encoding/binary"
	"math"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// Value represents a single decoded SQLite record column.
type Value struct {
	Kind    string // null | int | float | text | blob
	Int64   int64
	Float64 float64
	Text    string
	Blob    []byte
}

func (v Value) String() string {
	switch v.Kind {
	case "text":
		return v.Text
	case "blob":
		if utf8.Valid(v.Blob) {
			return string(v.Blob)
		}
		return ""
	default:
		return ""
	}
}

// ReadVarint decodes a big-endian 1..9 byte SQLite varint starting at off.
func ReadVarint(buf []byte, off int) (int64, int, bool) {
	if off < 0 || off >= len(buf) {
		return 0, off, false
	}
	var val uint64
	for i := 0; i < 8; i++ {
		if off+i >= len(buf) {
			return 0, off, false
		}
		b := buf[off+i]
		val = (val << 7) | uint64(b&0x7f)
		if (b & 0x80) == 0 {
			return int64(val), off + i + 1, true
		}
	}
	if off+8 >= len(buf) {
		return 0, off, false
	}
	val = (val << 8) | uint64(buf[off+8])
	return int64(val), off + 9, true
}

func serialTypeSize(st int64) (int, bool) {
	if st < 0 {
		return 0, false
	}
	switch st {
	case 0, 8, 9:
		return 0, true
	case 1:
		return 1, true
	case 2:
		return 2, true
	case 3:
		return 3, true
	case 4:
		return 4, true
	case 5:
		return 6, true
	case 6, 7:
		return 8, true
	case 10, 11:
		return 0, false // internal/reserved serial types
	default:
		if st%2 == 0 {
			return int((st - 12) / 2), true
		}
		return int((st - 13) / 2), true
	}
}

// DecodeRecord parses an in-memory UTF-8 SQLite record payload into typed columns with strict bounds checks.
func DecodeRecord(payload []byte) ([]Value, bool) {
	return DecodeRecordWithEncoding(payload, 1)
}

// DecodeRecordWithEncoding parses an in-memory SQLite record payload honoring the DB header text encoding (1=UTF-8, 2=UTF-16LE, 3=UTF-16BE).
func DecodeRecordWithEncoding(payload []byte, encoding uint32) ([]Value, bool) {
	return decodeRecordInternal(payload, encoding, false)
}

// DecodeRecordPartialWithEncoding attempts to recover prefix columns from truncated/overflowed deleted records.
func DecodeRecordPartialWithEncoding(payload []byte, encoding uint32) ([]Value, bool) {
	return decodeRecordInternal(payload, encoding, true)
}

func decodeRecordInternal(payload []byte, encoding uint32, allowPartial bool) ([]Value, bool) {
	if len(payload) < 2 {
		return nil, false
	}
	hdrLen, off, ok := ReadVarint(payload, 0)
	if !ok || hdrLen < 2 || hdrLen > int64(len(payload)) {
		return nil, false
	}
	var serialTypes []int64
	for int64(off) < hdrLen {
		st, next, ok := ReadVarint(payload, off)
		if !ok {
			return nil, false
		}
		serialTypes = append(serialTypes, st)
		off = next
		if len(serialTypes) > 512 {
			return nil, false
		}
	}
	if int64(off) != hdrLen || len(serialTypes) == 0 {
		return nil, false
	}

	dataOff := int(hdrLen)
	vals := make([]Value, 0, len(serialTypes))
	for _, st := range serialTypes {
		sz, ok := serialTypeSize(st)
		if !ok {
			return nil, false
		}
		if dataOff+sz > len(payload) {
			if !allowPartial {
				return nil, false
			}
			avail := len(payload) - dataOff
			if avail >= 4 && st >= 13 && st%2 == 1 {
				vals = append(vals, Value{Kind: "text", Text: decodeSQLiteText(payload[dataOff:], encoding)})
			} else if avail > 0 && st >= 12 && st%2 == 0 {
				cp := make([]byte, avail)
				copy(cp, payload[dataOff:])
				vals = append(vals, Value{Kind: "blob", Blob: cp})
			}
			break
		}
		chunk := payload[dataOff : dataOff+sz]
		dataOff += sz

		switch {
		case st == 0:
			vals = append(vals, Value{Kind: "null"})
		case st == 8:
			vals = append(vals, Value{Kind: "int", Int64: 0})
		case st == 9:
			vals = append(vals, Value{Kind: "int", Int64: 1})
		case st >= 1 && st <= 6:
			vals = append(vals, Value{Kind: "int", Int64: decodeSignedBigEndian(chunk)})
		case st == 7:
			bits := binary.BigEndian.Uint64(chunk)
			vals = append(vals, Value{Kind: "float", Float64: math.Float64frombits(bits)})
		case st >= 12 && st%2 == 0:
			cp := make([]byte, len(chunk))
			copy(cp, chunk)
			vals = append(vals, Value{Kind: "blob", Blob: cp})
		case st >= 13 && st%2 == 1:
			vals = append(vals, Value{Kind: "text", Text: decodeSQLiteText(chunk, encoding)})
		}
	}
	return vals, len(vals) > 0
}

func decodeSQLiteText(b []byte, encoding uint32) string {
	switch encoding {
	case 2: // UTF-16LE
		n := len(b) / 2
		if n == 0 {
			return ""
		}
		u16 := make([]uint16, n)
		for i := 0; i < n; i++ {
			u16[i] = binary.LittleEndian.Uint16(b[i*2 : i*2+2])
		}
		return string(utf16.Decode(u16))
	case 3: // UTF-16BE
		n := len(b) / 2
		if n == 0 {
			return ""
		}
		u16 := make([]uint16, n)
		for i := 0; i < n; i++ {
			u16[i] = binary.BigEndian.Uint16(b[i*2 : i*2+2])
		}
		return string(utf16.Decode(u16))
	default:
		return string(b)
	}
}

func decodeSignedBigEndian(b []byte) int64 {
	if len(b) == 0 {
		return 0
	}
	var u uint64
	if b[0]&0x80 != 0 {
		u = ^uint64(0)
	}
	for _, x := range b {
		u = (u << 8) | uint64(x)
	}
	return int64(u)
}

// isForensicUsefulText filters out random binary noise when carving freed/unallocated pages.
func isForensicUsefulText(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) < 6 || !utf8.ValidString(s) {
		return false
	}
	printable := 0
	total := 0
	for _, r := range s {
		total++
		if unicode.IsPrint(r) || r == '\n' || r == '\r' || r == '\t' {
			printable++
		}
	}
	return total > 0 && float64(printable)/float64(total) >= 0.85
}
