package parser

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

// Comparator defines a strict weak ordering over LevelDB user keys.
type Comparator interface {
	Name() string
	Compare(a, b []byte) int
}

// BytewiseComparator implements LevelDB's default lexicographical byte comparator.
type BytewiseComparator struct{}

func (BytewiseComparator) Name() string            { return "leveldb.BytewiseComparator" }
func (BytewiseComparator) Compare(a, b []byte) int { return bytes.Compare(a, b) }

// IDBComparator implements Chromium's idb_cmp1 IndexedDB LevelDB comparator.
type IDBComparator struct{}

func (IDBComparator) Name() string            { return "idb_cmp1" }
func (IDBComparator) Compare(a, b []byte) int { return CompareIDBKeys(a, b) }

// ComparatorByName returns the matching Comparator for a MANIFEST comparator
// name, defaulting to BytewiseComparator when unknown or empty.
func ComparatorByName(name string) Comparator {
	if name == "idb_cmp1" {
		return IDBComparator{}
	}
	return BytewiseComparator{}
}

// Chromium IndexedDB LevelDB key coding constants (indexed_db_leveldb_coding.cc).
const (
	idbKeyNullType   byte = 0
	idbKeyStringType byte = 1
	idbKeyDateType   byte = 2
	idbKeyNumberType byte = 3
	idbKeyArrayType  byte = 4
	idbKeyMinKeyType byte = 5
	idbKeyBinaryType byte = 6

	idbObjectStoreDataIndexID int64 = 1
	idbExistsEntryIndexID     int64 = 2
	idbBlobEntryIndexID       int64 = 3
	idbMinimumIndexID         int64 = 30

	idbMaxSimpleGlobalMetaByte   byte = 7
	idbScopesPrefixByte          byte = 50
	idbDatabaseFreeListByte      byte = 100
	idbDatabaseNameByte          byte = 201
	idbMaxSimpleDatabaseMetaByte byte = 6
	idbObjectStoreMetaByte       byte = 50
	idbIndexMetaByte             byte = 100
	idbObjectStoreFreeListByte   byte = 150
	idbIndexFreeListByte         byte = 151
	idbObjectStoreNamesByte      byte = 200
	idbIndexNamesByte            byte = 201

	idbMaxKeyDepth = 64
)

// idbTypeRank maps encoded IDBKey type tags to Chromium CompareTypes order:
// Min (5) < Number (3) < Date (2) < String (1) < Binary (6) < Array (4) < Null (0).
var idbTypeRank = [7]int{
	idbKeyNullType:   6,
	idbKeyStringType: 3,
	idbKeyDateType:   2,
	idbKeyNumberType: 1,
	idbKeyArrayType:  5,
	idbKeyMinKeyType: 0,
	idbKeyBinaryType: 4,
}

type idbPrefixKind uint8

const (
	idbPrefixInvalid idbPrefixKind = iota
	idbPrefixGlobalMeta
	idbPrefixDatabaseMeta
	idbPrefixObjectStoreData
	idbPrefixExistsEntry
	idbPrefixBlobEntry
	idbPrefixIndexData
)

type idbKeyPrefix struct {
	databaseID    int64
	objectStoreID int64
	indexID       int64
}

func (p idbKeyPrefix) canBeValid() bool {
	return p.databaseID >= 0 && p.objectStoreID >= 0 && p.indexID >= 0
}

func (p idbKeyPrefix) kind() idbPrefixKind {
	if !p.canBeValid() {
		return idbPrefixInvalid
	}
	if p.databaseID == 0 {
		return idbPrefixGlobalMeta
	}
	if p.objectStoreID == 0 {
		return idbPrefixDatabaseMeta
	}
	switch {
	case p.indexID == idbObjectStoreDataIndexID:
		return idbPrefixObjectStoreData
	case p.indexID == idbExistsEntryIndexID:
		return idbPrefixExistsEntry
	case p.indexID == idbBlobEntryIndexID:
		return idbPrefixBlobEntry
	case p.indexID >= idbMinimumIndexID:
		return idbPrefixIndexData
	default:
		return idbPrefixInvalid
	}
}

func (p idbKeyPrefix) compare(other idbKeyPrefix) int {
	if c := compareInt64(p.databaseID, other.databaseID); c != 0 {
		return c
	}
	if c := compareInt64(p.objectStoreID, other.objectStoreID); c != 0 {
		return c
	}
	return compareInt64(p.indexID, other.indexID)
}

func compareInt64(a, b int64) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func compareInt(a, b int) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

// decodeIDBVarInt decodes Chromium's canonical unsigned LEB128 varint into int64,
// rejecting overlong trailing zero bytes and 64-bit shift overflow.
func decodeIDBVarInt(b []byte) (int64, []byte, bool) {
	var ret uint64
	shift := uint(0)
	for i := 0; i < len(b); i++ {
		if shift >= 64 {
			return 0, b, false
		}
		c := b[i]
		if shift != 0 && c == 0 {
			return 0, b, false
		}
		pre := uint64(c & 0x7f)
		shifted := pre << shift
		if (shifted >> shift) != pre {
			return 0, b, false
		}
		ret |= shifted
		shift += 7
		if c&0x80 == 0 {
			return int64(ret), b[i+1:], true
		}
	}
	return 0, b, false
}

func decodeIDBInt(b []byte) int64 {
	var ret int64
	for i, c := range b {
		ret |= int64(c) << (uint(i) * 8)
	}
	return ret
}

func encodeIDBIntMinimal(v int64) []byte {
	u := uint64(v)
	var buf [8]byte
	n := 0
	for {
		buf[n] = byte(u & 0xff)
		u >>= 8
		n++
		if u == 0 {
			break
		}
	}
	return buf[:n]
}

func encodeIDBKeyPrefix(p idbKeyPrefix) []byte {
	db := encodeIDBIntMinimal(p.databaseID)
	os := encodeIDBIntMinimal(p.objectStoreID)
	idx := encodeIDBIntMinimal(p.indexID)
	first := byte((len(db)-1)<<5 | (len(os)-1)<<2 | (len(idx) - 1))
	out := make([]byte, 0, 1+len(db)+len(os)+len(idx))
	out = append(out, first)
	out = append(out, db...)
	out = append(out, os...)
	out = append(out, idx...)
	return out
}

func decodeIDBKeyPrefix(b []byte) (idbKeyPrefix, []byte, bool) {
	if len(b) == 0 {
		return idbKeyPrefix{}, b, false
	}
	first := b[0]
	dbN := int((first>>5)&0x7) + 1
	osN := int((first>>2)&0x7) + 1
	idxN := int(first&0x3) + 1
	need := 1 + dbN + osN + idxN
	if len(b) < need {
		return idbKeyPrefix{}, b, false
	}
	p := idbKeyPrefix{
		databaseID:    decodeIDBInt(b[1 : 1+dbN]),
		objectStoreID: decodeIDBInt(b[1+dbN : 1+dbN+osN]),
		indexID:       decodeIDBInt(b[1+dbN+osN : need]),
	}
	return p, b[need:], true
}

func decodeIDBLenBytes(b []byte, unitSize int) ([]byte, []byte, bool) {
	n, rem, ok := decodeIDBVarInt(b)
	if !ok || n < 0 || n > int64(len(rem)/unitSize) {
		return nil, b, false
	}
	byteLen := int(n) * unitSize
	return rem[:byteLen], rem[byteLen:], true
}

func compareIDBLenBytes(a, b []byte, unitSize int) (int, []byte, []byte, bool) {
	ba, remA, okA := decodeIDBLenBytes(a, unitSize)
	bb, remB, okB := decodeIDBLenBytes(b, unitSize)
	if !okA || !okB {
		return 0, a, b, false
	}
	return bytes.Compare(ba, bb), remA, remB, true
}

func compareIDBFloat64(a, b []byte) (int, []byte, []byte, bool) {
	if len(a) < 8 || len(b) < 8 {
		return 0, a, b, false
	}
	da := math.Float64frombits(binary.LittleEndian.Uint64(a[:8]))
	db := math.Float64frombits(binary.LittleEndian.Uint64(b[:8]))
	if da < db {
		return -1, a[8:], b[8:], true
	}
	if da > db {
		return 1, a[8:], b[8:], true
	}
	return 0, a[8:], b[8:], true
}

func compareEncodedIDBKeys(a, b []byte, depth int) (int, []byte, []byte, bool) {
	if depth > idbMaxKeyDepth || len(a) == 0 || len(b) == 0 {
		return 0, a, b, false
	}
	tagA, tagB := a[0], b[0]
	if int(tagA) >= len(idbTypeRank) || int(tagB) >= len(idbTypeRank) {
		return 0, a, b, false
	}
	if c := compareInt(idbTypeRank[tagA], idbTypeRank[tagB]); c != 0 {
		return c, a[1:], b[1:], true
	}
	remA, remB := a[1:], b[1:]
	switch tagA {
	case idbKeyNullType, idbKeyMinKeyType:
		return 0, remA, remB, true
	case idbKeyNumberType, idbKeyDateType:
		return compareIDBFloat64(remA, remB)
	case idbKeyStringType:
		return compareIDBLenBytes(remA, remB, 2)
	case idbKeyBinaryType:
		return compareIDBLenBytes(remA, remB, 1)
	case idbKeyArrayType:
		return compareIDBArrayKeys(remA, remB, depth+1)
	default:
		return 0, a, b, false
	}
}

func compareIDBArrayKeys(a, b []byte, depth int) (int, []byte, []byte, bool) {
	lenA, remA, okA := decodeIDBVarInt(a)
	lenB, remB, okB := decodeIDBVarInt(b)
	if !okA || !okB || lenA < 0 || lenB < 0 {
		return 0, a, b, false
	}
	limit := lenA
	if lenB < limit {
		limit = lenB
	}
	for i := int64(0); i < limit; i++ {
		var cmp int
		var ok bool
		cmp, remA, remB, ok = compareEncodedIDBKeys(remA, remB, depth)
		if !ok || cmp != 0 {
			return cmp, remA, remB, ok
		}
	}
	return compareInt64(lenA, lenB), remA, remB, true
}

func compareIDBVarIntPair(a, b []byte) (int, []byte, []byte, bool) {
	va, remA, okA := decodeIDBVarInt(a)
	vb, remB, okB := decodeIDBVarInt(b)
	if !okA || !okB || va < 0 || vb < 0 {
		return 0, a, b, false
	}
	return compareInt64(va, vb), remA, remB, true
}

func compareIDBBytePair(a, b []byte) (int, bool) {
	if len(a) == 0 || len(b) == 0 {
		return 0, false
	}
	return compareInt(int(a[0]), int(b[0])), true
}

func compareIDBGlobalMeta(p idbKeyPrefix, a, b []byte) (int, bool) {
	if c := compareInt(int(a[0]), int(b[0])); c != 0 {
		return c, true
	}
	tag, remA, remB := a[0], a[1:], b[1:]
	if tag < idbMaxSimpleGlobalMetaByte {
		return 0, true
	}
	if tag == idbScopesPrefixByte {
		return bytes.Compare(remA, remB), true
	}
	if p.objectStoreID != 0 || p.indexID != 0 {
		return 0, false
	}
	if tag == idbDatabaseFreeListByte {
		c, _, _, ok := compareIDBVarIntPair(remA, remB)
		return c, ok
	}
	if tag == idbDatabaseNameByte {
		c, remA, remB, ok := compareIDBLenBytes(remA, remB, 2)
		if !ok || c != 0 {
			return c, ok
		}
		c, _, _, ok = compareIDBLenBytes(remA, remB, 2)
		return c, ok
	}
	return 0, false
}

// idbDBMetaSpec describes the field sequence after the metadata type byte:
// varintCount leading non-negative varints followed by an optional trailing
// single byte (hasTrailByte) or UTF-16BE string (hasTrailStr).
type idbDBMetaSpec struct {
	varintCount  int
	hasTrailByte bool
	hasTrailStr  bool
}

var idbDBMetaSpecs = map[byte]idbDBMetaSpec{
	idbObjectStoreMetaByte:     {varintCount: 1, hasTrailByte: true},
	idbIndexMetaByte:           {varintCount: 2, hasTrailByte: true},
	idbObjectStoreFreeListByte: {varintCount: 1},
	idbIndexFreeListByte:       {varintCount: 2},
	idbObjectStoreNamesByte:    {hasTrailStr: true},
	idbIndexNamesByte:          {varintCount: 1, hasTrailStr: true},
}

func compareIDBDatabaseMeta(p idbKeyPrefix, a, b []byte) (int, bool) {
	if c := compareInt(int(a[0]), int(b[0])); c != 0 {
		return c, true
	}
	tag, remA, remB := a[0], a[1:], b[1:]
	if tag < idbMaxSimpleDatabaseMetaByte {
		return 0, true
	}
	spec, known := idbDBMetaSpecs[tag]
	if !known || p.databaseID <= 0 || p.indexID != 0 {
		return 0, false
	}
	for i := 0; i < spec.varintCount; i++ {
		var c int
		var ok bool
		c, remA, remB, ok = compareIDBVarIntPair(remA, remB)
		if !ok || c != 0 {
			return c, ok
		}
	}
	if spec.hasTrailByte {
		return compareIDBBytePair(remA, remB)
	}
	if spec.hasTrailStr {
		c, _, _, ok := compareIDBLenBytes(remA, remB, 2)
		return c, ok
	}
	return 0, true
}

func compareIDBIndexData(a, b []byte) (int, bool) {
	c, remA, remB, ok := compareEncodedIDBKeys(a, b, 0)
	if !ok || c != 0 {
		return c, ok
	}
	seqA, seqB := int64(-1), int64(-1)
	if len(remA) > 0 {
		seqA, remA, ok = decodeIDBVarInt(remA)
		if !ok {
			return 0, true
		}
	}
	if len(remB) > 0 {
		seqB, remB, ok = decodeIDBVarInt(remB)
		if !ok {
			return 0, true
		}
	}
	if len(remA) == 0 || len(remB) == 0 {
		return compareInt(len(remA), len(remB)), true
	}
	c, _, _, ok = compareEncodedIDBKeys(remA, remB, 0)
	if !ok || c != 0 {
		return c, ok
	}
	return compareInt64(seqA, seqB), true
}

// CompareIDBKeysChecked compares two Chromium IndexedDB (idb_cmp1) keys and
// reports whether both keys were structurally valid under Chromium's comparator.
func CompareIDBKeysChecked(a, b []byte) (int, bool) {
	pA, remA, okA := decodeIDBKeyPrefix(a)
	pB, remB, okB := decodeIDBKeyPrefix(b)
	if !okA || !okB || !pA.canBeValid() || !pB.canBeValid() {
		return 0, false
	}
	if c := pA.compare(pB); c != 0 {
		return c, true
	}
	kind := pA.kind()
	if kind == idbPrefixInvalid || len(remA) == 0 || len(remB) == 0 {
		return 0, false
	}
	switch kind {
	case idbPrefixGlobalMeta:
		return compareIDBGlobalMeta(pA, remA, remB)
	case idbPrefixDatabaseMeta:
		return compareIDBDatabaseMeta(pA, remA, remB)
	case idbPrefixObjectStoreData, idbPrefixExistsEntry, idbPrefixBlobEntry:
		c, _, _, ok := compareEncodedIDBKeys(remA, remB, 0)
		return c, ok
	case idbPrefixIndexData:
		return compareIDBIndexData(remA, remB)
	default:
		return 0, false
	}
}

func isValidIDBKey(k []byte) bool {
	_, ok := CompareIDBKeysChecked(k, k)
	return ok
}

// CompareIDBKeys implements Chromium's idb_cmp1 ordering for all valid keys and
// provides a deterministic strict-weak-order fallback for corrupt/malformed keys
// (valid keys sort before malformed keys; malformed keys compare bytewise).
func CompareIDBKeys(a, b []byte) int {
	if c, ok := CompareIDBKeysChecked(a, b); ok {
		return c
	}
	validA := isValidIDBKey(a)
	validB := isValidIDBKey(b)
	if validA != validB {
		if validA {
			return -1
		}
		return 1
	}
	return bytes.Compare(a, b)
}

func canonicalizeIDBLenPrefixed(buf []byte, off, unit int) (int, bool) {
	n, rem, ok := decodeIDBVarInt(buf[off:])
	if !ok || n < 0 || n > int64(len(rem)/unit) {
		return off, false
	}
	return len(buf) - len(rem) + int(n)*unit, true
}

func canonicalizeIDBArray(buf []byte, off, depth int) (int, bool) {
	cnt, rem, ok := decodeIDBVarInt(buf[off:])
	if !ok || cnt < 0 || cnt > int64(len(rem)) {
		return off, false
	}
	cur := len(buf) - len(rem)
	for i := int64(0); i < cnt; i++ {
		cur, ok = canonicalizeIDBKeyValue(buf, cur, depth+1)
		if !ok {
			return cur, false
		}
	}
	return cur, true
}

func canonicalizeIDBKeyValue(buf []byte, off, depth int) (int, bool) {
	if depth > idbMaxKeyDepth || off >= len(buf) {
		return off, false
	}
	tag := buf[off]
	off++
	switch tag {
	case idbKeyNullType, idbKeyMinKeyType:
		return off, true
	case idbKeyNumberType, idbKeyDateType:
		if len(buf)-off < 8 {
			return off, false
		}
		if binary.LittleEndian.Uint64(buf[off:off+8]) == 1<<63 {
			binary.LittleEndian.PutUint64(buf[off:off+8], 0)
		}
		return off + 8, true
	case idbKeyStringType:
		return canonicalizeIDBLenPrefixed(buf, off, 2)
	case idbKeyBinaryType:
		return canonicalizeIDBLenPrefixed(buf, off, 1)
	case idbKeyArrayType:
		return canonicalizeIDBArray(buf, off, depth)
	default:
		return off, false
	}
}

// CanonicalizeIDBKey rewrites semantically equivalent valid idb_cmp1 keys
// (non-minimal KeyPrefix integer widths and IEEE-754 -0.0 doubles) to a single
// canonical byte form so hash-based liveness maps agree with CompareIDBKeys.
func CanonicalizeIDBKey(raw []byte) []byte {
	p, rem, ok := decodeIDBKeyPrefix(raw)
	if !ok || !p.canBeValid() || p.kind() == idbPrefixInvalid || len(rem) == 0 {
		return raw
	}
	canonPrefix := encodeIDBKeyPrefix(p)
	out := make([]byte, 0, len(canonPrefix)+len(rem))
	out = append(out, canonPrefix...)
	out = append(out, rem...)
	if p.kind() == idbPrefixGlobalMeta || p.kind() == idbPrefixDatabaseMeta {
		return out
	}
	nextOff, ok := canonicalizeIDBKeyValue(out, len(canonPrefix), 0)
	if !ok {
		return raw
	}
	if p.kind() == idbPrefixIndexData && nextOff < len(out) {
		if !canonicalizeIDBIndexTail(out, nextOff) {
			return raw
		}
	}
	return out
}

func canonicalizeIDBIndexTail(buf []byte, off int) bool {
	_, tail, ok := decodeIDBVarInt(buf[off:])
	if !ok {
		return false
	}
	pkOff := len(buf) - len(tail)
	if pkOff >= len(buf) {
		return true
	}
	_, ok = canonicalizeIDBKeyValue(buf, pkOff, 0)
	return ok
}

// IDBKeyInfo holds the structured components decoded from a Chromium idb_cmp1
// LevelDB key for forensic inspection and VQL surfacing.
type IDBKeyInfo struct {
	Kind            string
	SubType         string
	DatabaseID      int64
	ObjectStoreID   int64
	IndexID         int64
	Origin          string
	DatabaseName    string
	ObjectStoreName string
	IndexName       string
	UserKey         string
	UserKeyType     string
	PrimaryKey      string
	PrimaryKeyType  string
	SequenceNumber  int64
}

func decodeUTF16BE(b []byte) string {
	if len(b) == 0 || len(b)%2 != 0 {
		return ""
	}
	u16 := make([]uint16, len(b)/2)
	for i := range u16 {
		u16[i] = binary.BigEndian.Uint16(b[2*i : 2*i+2])
	}
	return string(utf16.Decode(u16))
}

func decodeIDBString(b []byte) (string, []byte, bool) {
	raw, rem, ok := decodeIDBLenBytes(b, 2)
	if !ok {
		return "", b, false
	}
	return decodeUTF16BE(raw), rem, true
}

func decodeIDBFloatText(b []byte, isDate bool) (string, string, []byte, bool) {
	if len(b) < 8 {
		return "", "", b, false
	}
	v := math.Float64frombits(binary.LittleEndian.Uint64(b[:8]))
	if !isDate {
		if v == 0 {
			v = 0
		}
		return strconv.FormatFloat(v, 'g', -1, 64), "Number", b[8:], true
	}
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return strconv.FormatFloat(v, 'g', -1, 64), "Date", b[8:], true
	}
	return time.UnixMilli(int64(v)).UTC().Format(time.RFC3339Nano), "Date", b[8:], true
}

func decodeIDBArrayText(b []byte, depth int) (string, string, []byte, bool) {
	cnt, tail, ok := decodeIDBVarInt(b)
	if !ok || cnt < 0 || cnt > int64(len(tail)) {
		return "", "", b, false
	}
	parts := make([]string, 0, cnt)
	for i := int64(0); i < cnt; i++ {
		var elem string
		elem, _, tail, ok = decodeIDBValueText(tail, depth+1)
		if !ok {
			return "", "", b, false
		}
		parts = append(parts, elem)
	}
	return "[" + strings.Join(parts, ", ") + "]", "Array", tail, true
}

func decodeIDBValueText(b []byte, depth int) (string, string, []byte, bool) {
	if depth > idbMaxKeyDepth || len(b) == 0 {
		return "", "", b, false
	}
	tag, rest := b[0], b[1:]
	switch tag {
	case idbKeyNullType:
		return "null", "Null", rest, true
	case idbKeyMinKeyType:
		return "<min>", "Min", rest, true
	case idbKeyNumberType:
		return decodeIDBFloatText(rest, false)
	case idbKeyDateType:
		return decodeIDBFloatText(rest, true)
	case idbKeyStringType:
		s, tail, ok := decodeIDBString(rest)
		return s, "String", tail, ok
	case idbKeyBinaryType:
		raw, tail, ok := decodeIDBLenBytes(rest, 1)
		return hex.EncodeToString(raw), "Binary", tail, ok
	case idbKeyArrayType:
		return decodeIDBArrayText(rest, depth)
	default:
		return "", "", b, false
	}
}

var idbGlobalSimpleSubTypes = map[byte]string{
	0: "SchemaVersion",
	1: "MaxDatabaseId",
	2: "DataVersion",
	3: "RecoveryBlobJournal",
	4: "ActiveBlobJournal",
	5: "EarliestSweepTime",
	6: "EarliestCompactionTime",
}

var idbDatabaseSimpleSubTypes = map[byte]string{
	0: "OriginName",
	1: "DatabaseName",
	2: "UserStringVersion",
	3: "MaxObjectStoreId",
	4: "UserVersion",
	5: "BlobKeyGeneratorCurrentNumber",
}

var idbObjectStoreMetaSubTypes = map[byte]string{
	0: "Name",
	1: "KeyPath",
	2: "AutoIncrement",
	3: "Evictable",
	4: "LastVersion",
	5: "MaxIndexId",
	6: "HasKeyPath",
	7: "KeyGeneratorCurrentNumber",
}

var idbIndexMetaSubTypes = map[byte]string{
	0: "Name",
	1: "Unique",
	2: "KeyPath",
	3: "MultiEntry",
}

var idbPrefixDataKindNames = map[idbPrefixKind]string{
	idbPrefixObjectStoreData: "ObjectStoreData",
	idbPrefixExistsEntry:     "ExistsEntry",
	idbPrefixBlobEntry:       "BlobEntry",
}

func decodeIDBGlobalMetaInfo(info *IDBKeyInfo, rem []byte) bool {
	info.Kind = "GlobalMetadata"
	tag, rest := rem[0], rem[1:]
	if name, ok := idbGlobalSimpleSubTypes[tag]; ok {
		info.SubType = name
		return true
	}
	switch tag {
	case idbScopesPrefixByte:
		info.SubType = "Scopes"
		info.UserKey = hex.EncodeToString(rest)
		return true
	case idbDatabaseFreeListByte:
		id, _, ok := decodeIDBVarInt(rest)
		if !ok || id < 0 {
			return false
		}
		info.SubType, info.DatabaseID = "DatabaseFreeList", id
		return true
	case idbDatabaseNameByte:
		origin, r2, ok := decodeIDBString(rest)
		if !ok {
			return false
		}
		dbName, _, ok := decodeIDBString(r2)
		if !ok {
			return false
		}
		info.SubType, info.Origin, info.DatabaseName = "DatabaseName", origin, dbName
		return true
	default:
		info.SubType = fmt.Sprintf("Unknown(%d)", tag)
		return false
	}
}

func decodeMetaSubTypeLabel(table map[byte]string, code byte) string {
	if s := table[code]; s != "" {
		return s
	}
	return fmt.Sprintf("Meta(%d)", code)
}

func decodeIDBDatabaseMetaInfo(info *IDBKeyInfo, rem []byte) bool {
	info.Kind = "DatabaseMetadata"
	tag, rest := rem[0], rem[1:]
	if name, ok := idbDatabaseSimpleSubTypes[tag]; ok {
		info.SubType = name
		return true
	}
	spec, known := idbDBMetaSpecs[tag]
	if !known {
		info.SubType = fmt.Sprintf("Unknown(%d)", tag)
		return false
	}
	return applyIDBDatabaseMetaSpec(info, tag, spec, rest)
}

func applyIDBDatabaseMetaSpec(info *IDBKeyInfo, tag byte, spec idbDBMetaSpec, rest []byte) bool {
	var ids [2]int64
	for i := 0; i < spec.varintCount; i++ {
		v, next, ok := decodeIDBVarInt(rest)
		if !ok || v < 0 {
			return false
		}
		ids[i], rest = v, next
	}
	if spec.varintCount >= 1 {
		info.ObjectStoreID = ids[0]
	}
	if spec.varintCount >= 2 {
		info.IndexID = ids[1]
	}
	if spec.hasTrailByte {
		if len(rest) == 0 {
			return false
		}
		if tag == idbObjectStoreMetaByte {
			info.SubType = "ObjectStoreMetaData." + decodeMetaSubTypeLabel(idbObjectStoreMetaSubTypes, rest[0])
		} else {
			info.SubType = "IndexMetaData." + decodeMetaSubTypeLabel(idbIndexMetaSubTypes, rest[0])
		}
		return true
	}
	if spec.hasTrailStr {
		name, _, ok := decodeIDBString(rest)
		if !ok {
			return false
		}
		if tag == idbObjectStoreNamesByte {
			info.SubType, info.ObjectStoreName = "ObjectStoreName", name
		} else {
			info.SubType, info.IndexName = "IndexName", name
		}
		return true
	}
	if tag == idbObjectStoreFreeListByte {
		info.SubType = "ObjectStoreFreeList"
	} else {
		info.SubType = "IndexFreeList"
	}
	return true
}

func decodeIDBIndexDataInfo(info *IDBKeyInfo, rem []byte) bool {
	info.Kind = "IndexData"
	idxTxt, idxTyp, tail, ok := decodeIDBValueText(rem, 0)
	if !ok {
		return false
	}
	info.UserKey, info.UserKeyType = idxTxt, idxTyp
	if len(tail) == 0 {
		return true
	}
	seq, tail2, ok := decodeIDBVarInt(tail)
	if !ok {
		return false
	}
	info.SequenceNumber = seq
	if len(tail2) == 0 {
		return true
	}
	pkTxt, pkTyp, _, ok := decodeIDBValueText(tail2, 0)
	if !ok {
		return false
	}
	info.PrimaryKey, info.PrimaryKeyType = pkTxt, pkTyp
	return true
}

// DecodeIDBKey decodes a raw Chromium IndexedDB (idb_cmp1) LevelDB key into
// structured metadata and key fields. Returns (nil, false) for non-IDB or
// malformed keys.
func DecodeIDBKey(raw []byte) (*IDBKeyInfo, bool) {
	p, rem, ok := decodeIDBKeyPrefix(raw)
	if !ok || !p.canBeValid() || len(rem) == 0 {
		return nil, false
	}
	info := &IDBKeyInfo{
		DatabaseID:     p.databaseID,
		ObjectStoreID:  p.objectStoreID,
		IndexID:        p.indexID,
		SequenceNumber: -1,
	}
	kind := p.kind()
	if kind == idbPrefixGlobalMeta {
		return info, decodeIDBGlobalMetaInfo(info, rem)
	}
	if kind == idbPrefixDatabaseMeta {
		return info, decodeIDBDatabaseMetaInfo(info, rem)
	}
	if kind == idbPrefixIndexData {
		return info, decodeIDBIndexDataInfo(info, rem)
	}
	name, isData := idbPrefixDataKindNames[kind]
	if !isData {
		return nil, false
	}
	txt, typ, _, good := decodeIDBValueText(rem, 0)
	if !good {
		return nil, false
	}
	info.Kind, info.UserKey, info.UserKeyType = name, txt, typ
	info.PrimaryKey, info.PrimaryKeyType = txt, typ
	return info, true
}
