package parser

import (
	"bytes"
	"context"
	"encoding/binary"
	"math"
	"sort"
	"testing"
	"unicode/utf16"
)

func encodeTestUTF16BEWithLen(s string) []byte {
	u16 := utf16.Encode([]rune(s))
	var out []byte
	out = appendVarint(out, uint64(len(u16)))
	for _, c := range u16 {
		out = append(out, byte(c>>8), byte(c))
	}
	return out
}

func encodeTestIDBNumber(v float64) []byte {
	var out [9]byte
	out[0] = idbKeyNumberType
	binary.LittleEndian.PutUint64(out[1:], math.Float64bits(v))
	return out[:]
}

func encodeTestIDBDate(ms float64) []byte {
	var out [9]byte
	out[0] = idbKeyDateType
	binary.LittleEndian.PutUint64(out[1:], math.Float64bits(ms))
	return out[:]
}

func encodeTestIDBString(s string) []byte {
	return append([]byte{idbKeyStringType}, encodeTestUTF16BEWithLen(s)...)
}

func encodeTestIDBBinary(b []byte) []byte {
	out := []byte{idbKeyBinaryType}
	out = appendVarint(out, uint64(len(b)))
	return append(out, b...)
}

func encodeTestIDBArray(elems ...[]byte) []byte {
	out := []byte{idbKeyArrayType}
	out = appendVarint(out, uint64(len(elems)))
	for _, e := range elems {
		out = append(out, e...)
	}
	return out
}

func encodeTestIDBPrefix(db, osID, idx int64) []byte {
	return encodeIDBKeyPrefix(idbKeyPrefix{databaseID: db, objectStoreID: osID, indexID: idx})
}

func encodeTestObjectStoreKey(db, osID int64, encodedKey []byte) []byte {
	return append(encodeTestIDBPrefix(db, osID, idbObjectStoreDataIndexID), encodedKey...)
}

func encodeTestIndexDataKey(db, osID, idxID int64, indexKey []byte, seq uint64, primaryKey []byte) []byte {
	out := append(encodeTestIDBPrefix(db, osID, idxID), indexKey...)
	out = appendVarint(out, seq)
	return append(out, primaryKey...)
}

func encodeTestGlobalMeta(tag byte, payload ...byte) []byte {
	out := append(encodeTestIDBPrefix(0, 0, 0), tag)
	return append(out, payload...)
}

func encodeTestDatabaseNameKey(origin, dbName string) []byte {
	out := append(encodeTestIDBPrefix(0, 0, 0), idbDatabaseNameByte)
	out = append(out, encodeTestUTF16BEWithLen(origin)...)
	return append(out, encodeTestUTF16BEWithLen(dbName)...)
}

func encodeTestDBMeta(db int64, tag byte, payload ...byte) []byte {
	out := append(encodeTestIDBPrefix(db, 0, 0), tag)
	return append(out, payload...)
}

func manifestIDBEdit(logNum, nextFile, lastSeq uint64, newFiles [][2]uint64) []byte {
	var ve []byte
	ve = appendVarint(ve, veTagComparator)
	ve = appendLenPrefixed(ve, []byte("idb_cmp1"))
	ve = appendVarint(ve, veTagLogNumber)
	ve = appendVarint(ve, logNum)
	ve = appendVarint(ve, veTagNextFileNumber)
	ve = appendVarint(ve, nextFile)
	ve = appendVarint(ve, veTagLastSequence)
	ve = appendVarint(ve, lastSeq)
	for _, nf := range newFiles {
		ve = appendVarint(ve, veTagNewFile)
		ve = appendVarint(ve, nf[0])
		ve = appendVarint(ve, nf[1])
		ve = appendVarint(ve, 1024)
		ve = appendLenPrefixed(ve, []byte{0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0})
		ve = appendLenPrefixed(ve, []byte{0, 99, 99, 99, 0, 1, 0, 0, 0, 0, 0, 0, 0})
	}
	return makeWALFrame(walFullType, ve)
}

func orderedIDBMetaTestKeys() [][]byte {
	return [][]byte{
		encodeTestGlobalMeta(0),
		encodeTestGlobalMeta(1),
		encodeTestGlobalMeta(6),
		encodeTestGlobalMeta(idbScopesPrefixByte, 0x00, 0x01),
		encodeTestGlobalMeta(idbScopesPrefixByte, 0x00, 0x02),
		encodeTestGlobalMeta(idbDatabaseFreeListByte, 1),
		encodeTestGlobalMeta(idbDatabaseFreeListByte, 2),
		encodeTestDatabaseNameKey("https_a.example_0", "aa"),
		encodeTestDatabaseNameKey("https_a.example_0", "b"),
		encodeTestDatabaseNameKey("https_b.example_0", "a"),
		encodeTestDBMeta(1, 0),
		encodeTestDBMeta(1, 1),
		encodeTestDBMeta(1, idbObjectStoreMetaByte, 1, 0),
		encodeTestDBMeta(1, idbObjectStoreMetaByte, 1, 1),
		encodeTestDBMeta(1, idbIndexMetaByte, 1, 30, 0),
		encodeTestDBMeta(1, idbObjectStoreNamesByte, encodeTestUTF16BEWithLen("aa")...),
		encodeTestDBMeta(1, idbObjectStoreNamesByte, encodeTestUTF16BEWithLen("b")...),
		encodeTestDBMeta(1, idbIndexNamesByte, append([]byte{1}, encodeTestUTF16BEWithLen("aa")...)...),
		encodeTestDBMeta(1, idbIndexNamesByte, append([]byte{1}, encodeTestUTF16BEWithLen("b")...)...),
	}
}

func orderedIDBDataTestKeys() [][]byte {
	return [][]byte{
		encodeTestObjectStoreKey(1, 1, []byte{idbKeyMinKeyType}),
		encodeTestObjectStoreKey(1, 1, encodeTestIDBNumber(math.Inf(-1))),
		encodeTestObjectStoreKey(1, 1, encodeTestIDBNumber(-100.5)),
		encodeTestObjectStoreKey(1, 1, encodeTestIDBNumber(0)),
		encodeTestObjectStoreKey(1, 1, encodeTestIDBNumber(1.25)),
		encodeTestObjectStoreKey(1, 1, encodeTestIDBNumber(math.Inf(1))),
		encodeTestObjectStoreKey(1, 1, encodeTestIDBDate(-1000)),
		encodeTestObjectStoreKey(1, 1, encodeTestIDBDate(1700000000000)),
		encodeTestObjectStoreKey(1, 1, encodeTestIDBString("")),
		encodeTestObjectStoreKey(1, 1, encodeTestIDBString("aa")),
		encodeTestObjectStoreKey(1, 1, encodeTestIDBString("b")),
		encodeTestObjectStoreKey(1, 1, encodeTestIDBString("用户")),
		encodeTestObjectStoreKey(1, 1, encodeTestIDBBinary([]byte{0x00, 0x00})),
		encodeTestObjectStoreKey(1, 1, encodeTestIDBBinary([]byte{0x01})),
		encodeTestObjectStoreKey(1, 1, encodeTestIDBArray()),
		encodeTestObjectStoreKey(1, 1, encodeTestIDBArray(encodeTestIDBNumber(1), encodeTestIDBString("a"))),
		encodeTestObjectStoreKey(1, 1, encodeTestIDBArray(encodeTestIDBNumber(1), encodeTestIDBString("b"))),
		encodeTestObjectStoreKey(1, 1, encodeTestIDBArray(encodeTestIDBNumber(1), encodeTestIDBString("b"), encodeTestIDBNumber(0))),
		encodeTestObjectStoreKey(1, 1, []byte{idbKeyNullType}),
		append(encodeTestIDBPrefix(1, 1, idbExistsEntryIndexID), encodeTestIDBNumber(1)...),
		append(encodeTestIDBPrefix(1, 1, idbBlobEntryIndexID), encodeTestIDBNumber(1)...),
		encodeTestIndexDataKey(1, 1, 30, encodeTestIDBString("idx"), 99, encodeTestIDBNumber(1)),
		encodeTestIndexDataKey(1, 1, 30, encodeTestIDBString("idx"), 1, encodeTestIDBNumber(2)),
		encodeTestIndexDataKey(1, 1, 30, encodeTestIDBString("idx"), 2, encodeTestIDBNumber(2)),
		encodeTestObjectStoreKey(255, 1, encodeTestIDBNumber(1)),
		encodeTestObjectStoreKey(256, 1, encodeTestIDBNumber(1)),
	}
}

func TestIDBCmp1StrictOrderingAndAllKeyTypes(t *testing.T) {
	ordered := append(orderedIDBMetaTestKeys(), orderedIDBDataTestKeys()...)
	for i := range ordered {
		for j := range ordered {
			got, ok := CompareIDBKeysChecked(ordered[i], ordered[j])
			if !ok {
				t.Fatalf("CompareIDBKeysChecked(%d, %d) returned ok=false", i, j)
			}
			want := compareInt(i, j)
			if got != want {
				t.Fatalf("order violation between idx %d and %d: got %d want %d", i, j, got, want)
			}
		}
	}
}

func TestIDBCmp1NegativeZeroAndPrefixEquivalence(t *testing.T) {
	negZero := encodeTestObjectStoreKey(1, 1, encodeTestIDBNumber(math.Copysign(0, -1)))
	posZero := encodeTestObjectStoreKey(1, 1, encodeTestIDBNumber(0))
	if bytes.Equal(negZero, posZero) {
		t.Fatalf("test setup expected distinct raw bytes for -0.0 and +0.0")
	}
	if c, ok := CompareIDBKeysChecked(negZero, posZero); !ok || c != 0 {
		t.Fatalf("-0.0 must equal +0.0 under idb_cmp1: c=%d ok=%v", c, ok)
	}
	if !bytes.Equal(CanonicalizeIDBKey(negZero), CanonicalizeIDBKey(posZero)) {
		t.Fatalf("CanonicalizeIDBKey(-0.0) must match CanonicalizeIDBKey(+0.0)")
	}

	wideKey := append([]byte{1 << 5, 1, 0, 1, 1}, encodeTestIDBString("same")...)
	minKey := encodeTestObjectStoreKey(1, 1, encodeTestIDBString("same"))
	if c, ok := CompareIDBKeysChecked(wideKey, minKey); !ok || c != 0 {
		t.Fatalf("wide KeyPrefix must equal minimal KeyPrefix: c=%d ok=%v", c, ok)
	}
	if !bytes.Equal(CanonicalizeIDBKey(wideKey), CanonicalizeIDBKey(minKey)) {
		t.Fatalf("CanonicalizeIDBKey must normalize non-minimal KeyPrefix")
	}

	mixed := [][]byte{
		encodeTestObjectStoreKey(1, 1, encodeTestIDBNumber(5)),
		encodeTestObjectStoreKey(1, 1, encodeTestIDBString("a")),
		{}, {0xff},
		{0x00, 0x01, 0x01, 0x01, 0x03, 0x01},
		{0x00, 0x01, 0x01, 0x01, 0x7f},
	}
	for i := range mixed {
		for j := range mixed {
			if CompareIDBKeys(mixed[i], mixed[j]) != -CompareIDBKeys(mixed[j], mixed[i]) {
				t.Fatalf("anti-symmetry violated for (%d, %d)", i, j)
			}
		}
	}
}

func buildIDBSortedSSTable(entries []sstEntry) []byte {
	sorted := append([]sstEntry(nil), entries...)
	sort.Slice(sorted, func(i, j int) bool {
		if c := CompareIDBKeys(sorted[i].userKey, sorted[j].userKey); c != 0 {
			return c < 0
		}
		if sorted[i].seq != sorted[j].seq {
			return sorted[i].seq > sorted[j].seq
		}
		return sorted[i].recType > sorted[j].recType
	})
	return buildSSTable([][]sstEntry{sorted}, sstCompressionSnappy)
}

func buildMultiLevelIDBStore() (*memStore, map[string]string) {
	kMetaDB := encodeTestDatabaseNameKey("https_app.example_0", "VaultDB")
	kNumNeg := encodeTestObjectStoreKey(1, 1, encodeTestIDBNumber(-42.5))
	kNumNegZero := encodeTestObjectStoreKey(1, 1, encodeTestIDBNumber(math.Copysign(0, -1)))
	kNumPosZero := encodeTestObjectStoreKey(1, 1, encodeTestIDBNumber(0))
	kNumBig := encodeTestObjectStoreKey(1, 1, encodeTestIDBNumber(1024))
	kDate := encodeTestObjectStoreKey(1, 1, encodeTestIDBDate(1734480000000))
	kStrAA := encodeTestObjectStoreKey(1, 1, encodeTestIDBString("aa"))
	kStrB := encodeTestObjectStoreKey(1, 1, encodeTestIDBString("b"))
	kBin := encodeTestObjectStoreKey(1, 1, encodeTestIDBBinary([]byte{0xde, 0xad}))
	kArr := encodeTestObjectStoreKey(1, 1, encodeTestIDBArray(encodeTestIDBNumber(1), encodeTestIDBString("x")))
	kIdx1 := encodeTestIndexDataKey(1, 1, 30, encodeTestIDBString("email"), 50, encodeTestIDBNumber(1))
	kIdx2 := encodeTestIndexDataKey(1, 1, 30, encodeTestIDBString("email"), 10, encodeTestIDBNumber(2))
	kDeleted := encodeTestObjectStoreKey(1, 1, encodeTestIDBString("to_delete"))
	store := &memStore{files: map[string][]byte{
		"CURRENT":         []byte("MANIFEST-000001\n"),
		"MANIFEST-000001": manifestIDBEdit(10, 11, 30, [][2]uint64{{2, 5}, {1, 6}, {0, 7}, {0, 8}}),
		"000005.ldb": buildIDBSortedSSTable([]sstEntry{
			{kMetaDB, 1, RecordTypeValue, []byte{1}},
			{kNumNeg, 2, RecordTypeValue, []byte("l2_neg")},
			{kNumNegZero, 3, RecordTypeValue, []byte("l2_neg_zero")},
			{kDate, 4, RecordTypeValue, []byte("l2_date")},
			{kStrB, 5, RecordTypeValue, []byte("l2_str_b")},
			{kDeleted, 6, RecordTypeValue, []byte("l2_will_delete")},
			{kIdx2, 7, RecordTypeValue, []byte("l2_idx2")},
		}),
		"000006.ldb": buildIDBSortedSSTable([]sstEntry{
			{kNumPosZero, 10, RecordTypeValue, []byte("l1_pos_zero_wins")},
			{kNumBig, 11, RecordTypeValue, []byte("l1_big")},
			{kStrAA, 12, RecordTypeValue, []byte("l1_str_aa")},
			{kBin, 13, RecordTypeValue, []byte("l1_bin")},
			{kIdx1, 14, RecordTypeValue, []byte("l1_idx1")},
		}),
		"000007.ldb": buildIDBSortedSSTable([]sstEntry{
			{kStrB, 20, RecordTypeValue, []byte("l0a_str_b")},
			{kArr, 21, RecordTypeValue, []byte("l0a_arr")},
		}),
		"000008.ldb": buildIDBSortedSSTable([]sstEntry{
			{kStrB, 25, RecordTypeValue, []byte("l0b_str_b_wins")},
			{kDeleted, 26, RecordTypeDeletion, nil},
		}),
		"000010.log": makeWALFrame(walFullType, makeWriteBatch(30, []wbOp{{RecordTypeValue, kNumNeg, []byte("wal_neg_wins")}})),
	}}
	wantLive := map[string]string{
		string(CanonicalizeIDBKey(kMetaDB)): string([]byte{1}), string(CanonicalizeIDBKey(kNumNeg)): "wal_neg_wins",
		string(CanonicalizeIDBKey(kNumPosZero)): "l1_pos_zero_wins", string(CanonicalizeIDBKey(kNumBig)): "l1_big",
		string(CanonicalizeIDBKey(kDate)): "l2_date", string(CanonicalizeIDBKey(kStrAA)): "l1_str_aa",
		string(CanonicalizeIDBKey(kStrB)): "l0b_str_b_wins", string(CanonicalizeIDBKey(kBin)): "l1_bin",
		string(CanonicalizeIDBKey(kArr)): "l0a_arr", string(CanonicalizeIDBKey(kIdx1)): "l1_idx1",
		string(CanonicalizeIDBKey(kIdx2)): "l2_idx2",
	}
	return store, wantLive
}

func TestIDBCmp1MultiLevelSSTableMergeZeroDropZeroDup(t *testing.T) {
	store, wantLive := buildMultiLevelIDBStore()

	var mergedRecs []Record
	sum, err := WalkStoreMerged(context.Background(), store, Options{}, func(r Record) error {
		mergedRecs = append(mergedRecs, r)
		return nil
	})
	if err != nil {
		t.Fatalf("WalkStoreMerged: %v", err)
	}
	if sum.Comparator != "idb_cmp1" || sum.ActiveSSTables != 4 || sum.ActiveLogs != 1 {
		t.Fatalf("unexpected summary: %+v", sum)
	}
	assertMergedLiveSet(t, mergedRecs, wantLive, true)

	var walkRecs []Record
	if _, err := WalkStore(context.Background(), store, Options{}, func(r Record) error {
		walkRecs = append(walkRecs, r)
		return nil
	}); err != nil {
		t.Fatalf("WalkStore: %v", err)
	}
	assertMergedLiveSet(t, walkRecs, wantLive, false)
}

func assertMergedLiveSet(t *testing.T, recs []Record, wantLive map[string]string, checkOrder bool) {
	t.Helper()
	gotLive := make(map[string]string)
	liveCounts := make(map[string]int)
	for i, r := range recs {
		if checkOrder && i > 0 && CompareIDBKeys(recs[i-1].Key, r.Key) > 0 {
			t.Fatalf("merged output out of idb_cmp1 order at index %d", i)
		}
		if r.Status == StatusLive {
			ck := string(CanonicalizeIDBKey(r.Key))
			liveCounts[ck]++
			gotLive[ck] = string(r.Value)
		}
	}
	for k, cnt := range liveCounts {
		if cnt != 1 {
			t.Fatalf("duplicate Live emission (%d times) for key %x", cnt, []byte(k))
		}
	}
	if len(gotLive) != len(wantLive) {
		t.Fatalf("Live key count mismatch: got %d want %d", len(gotLive), len(wantLive))
	}
	for k, wantVal := range wantLive {
		if gotLive[k] != wantVal {
			t.Fatalf("key %x: got %q want %q", []byte(k), gotLive[k], wantVal)
		}
	}
}

func TestDecodeIDBKeyStructuredFields(t *testing.T) {
	dbKey := encodeTestDatabaseNameKey("https_example.com_0", "AppStore")
	info, ok := DecodeIDBKey(dbKey)
	if !ok || info.Kind != "GlobalMetadata" || info.SubType != "DatabaseName" || info.Origin != "https_example.com_0" || info.DatabaseName != "AppStore" {
		t.Fatalf("DecodeIDBKey DatabaseName failed: ok=%v info=%+v", ok, info)
	}

	osNameKey := encodeTestDBMeta(2, idbObjectStoreNamesByte, encodeTestUTF16BEWithLen("messages")...)
	info, ok = DecodeIDBKey(osNameKey)
	if !ok || info.Kind != "DatabaseMetadata" || info.SubType != "ObjectStoreName" || info.DatabaseID != 2 || info.ObjectStoreName != "messages" {
		t.Fatalf("DecodeIDBKey ObjectStoreName failed: ok=%v info=%+v", ok, info)
	}

	dataKey := encodeTestObjectStoreKey(2, 5, encodeTestIDBArray(encodeTestIDBString("chat"), encodeTestIDBNumber(42)))
	info, ok = DecodeIDBKey(dataKey)
	if !ok || info.Kind != "ObjectStoreData" || info.DatabaseID != 2 || info.ObjectStoreID != 5 || info.PrimaryKey != "[chat, 42]" || info.PrimaryKeyType != "Array" {
		t.Fatalf("DecodeIDBKey ObjectStoreData failed: ok=%v info=%+v", ok, info)
	}

	idxKey := encodeTestIndexDataKey(2, 5, 31, encodeTestIDBString("alice@example.com"), 7, encodeTestIDBNumber(99))
	info, ok = DecodeIDBKey(idxKey)
	if !ok || info.Kind != "IndexData" || info.IndexID != 31 || info.UserKey != "alice@example.com" || info.PrimaryKey != "99" || info.SequenceNumber != 7 {
		t.Fatalf("DecodeIDBKey IndexData failed: ok=%v info=%+v", ok, info)
	}
}
