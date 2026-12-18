package parser

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func snapshotDirSHA256(t *testing.T, root string) map[string]string {
	t.Helper()
	digests := make(map[string]string)
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, relErr := filepath.Rel(root, p)
		if relErr != nil || rel == "." {
			return relErr
		}
		if d.IsDir() {
			digests[rel] = "dir"
			return nil
		}
		data, readErr := os.ReadFile(p)
		if readErr != nil {
			return readErr
		}
		sum := sha256.Sum256(data)
		digests[rel] = hex.EncodeToString(sum[:])
		return nil
	})
	if err != nil {
		t.Fatalf("WalkDir(%s): %v", root, err)
	}
	return digests
}

func writeStoreFiles(t *testing.T, dir string, files map[string][]byte) {
	t.Helper()
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
}

func TestOSStoreZeroWriteDirectoryProof(t *testing.T) {
	dir := t.TempDir()
	sst := buildSSTable([][]sstEntry{{
		{userKey: []byte("persisted"), seq: 1, recType: RecordTypeValue, val: []byte("sstable_val")},
		{userKey: []byte("removed"), seq: 2, recType: RecordTypeValue, val: []byte("old_val")},
	}}, sstCompressionSnappy)
	wal := makeWALFrame(walFullType, makeWriteBatch(3, []wbOp{
		{recType: RecordTypeValue, key: []byte("wal_live"), val: []byte("hot_val")},
		{recType: RecordTypeDeletion, key: []byte("removed")},
	}))
	writeStoreFiles(t, dir, map[string][]byte{
		"CURRENT":         []byte("MANIFEST-000001\n"),
		"MANIFEST-000001": manifestEdit(10, 0, 11, 4, [][2]uint64{{0, 5}}),
		"000005.ldb":      sst,
		"000010.log":      wal,
	})

	before := snapshotDirSHA256(t, dir)
	store, err := OpenOSStore(dir)
	if err != nil {
		t.Fatalf("OpenOSStore: %v", err)
	}
	defer store.Close()

	var count int
	if _, err := WalkStore(context.Background(), store, Options{}, func(Record) error {
		count++
		return nil
	}); err != nil || count != 4 {
		t.Fatalf("WalkStore: count=%d err=%v", count, err)
	}
	if _, err := WalkStore(context.Background(), store, Options{RawOnly: true}, func(Record) error {
		return nil
	}); err != nil {
		t.Fatalf("WalkStore RawOnly: %v", err)
	}

	after := snapshotDirSHA256(t, dir)
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("directory mutated during read-only scan:\nbefore=%v\nafter=%v", before, after)
	}
	for _, forbidden := range []string{"LOCK", "LOG", "LOG.old"} {
		if _, exists := after[forbidden]; exists {
			t.Fatalf("read-only scan must never create %s", forbidden)
		}
	}
}

type staleSizeOSStore struct {
	base            *OSStore
	staleSizeByName map[string]int64
}

func (s *staleSizeOSStore) ListFiles() ([]FileEntry, error) {
	entries, err := s.base.ListFiles()
	if err != nil {
		return nil, err
	}
	for i := range entries {
		if forced, ok := s.staleSizeByName[entries[i].Name]; ok {
			entries[i].Size = forced
		}
	}
	return entries, nil
}

func (s *staleSizeOSStore) Open(name string) (FileHandle, int64, error) {
	fh, sz, err := s.base.Open(name)
	if err != nil {
		return nil, 0, err
	}
	if forced, ok := s.staleSizeByName[name]; ok {
		return fh, forced, nil
	}
	return fh, sz, nil
}

func assertLiveAppendResult(t *testing.T, st Store) {
	t.Helper()
	var recs []Record
	if _, err := WalkStore(context.Background(), st, Options{}, func(r Record) error {
		recs = append(recs, r)
		return nil
	}); err != nil {
		t.Fatalf("WalkStore: %v", err)
	}
	if len(recs) != 4 {
		t.Fatalf("expected 4 records including live append, got %d: %+v", len(recs), recs)
	}
	checks := []struct {
		key  string
		seq  uint64
		want LivenessStatus
	}{
		{"k_keep", 1, StatusLive},
		{"k_appended", 3, StatusLive},
		{"k_delete", 2, StatusDeleted},
		{"k_delete", 4, StatusDeleted},
	}
	for _, c := range checks {
		if got := statusFor(t, recs, "000010.log", c.key, c.seq); got != c.want {
			t.Fatalf("%s@%d: want %s, got %s", c.key, c.seq, c.want, got)
		}
	}
}

func TestOSStoreLiveAppendVisibility(t *testing.T) {
	dir := t.TempDir()
	walPath := filepath.Join(dir, "000010.log")
	initialFrame := makeWALFrame(walFullType, makeWriteBatch(1, []wbOp{
		{recType: RecordTypeValue, key: []byte("k_keep"), val: []byte("v1")},
		{recType: RecordTypeValue, key: []byte("k_delete"), val: []byte("before_del")},
	}))
	writeStoreFiles(t, dir, map[string][]byte{
		"CURRENT":         []byte("MANIFEST-000001\n"),
		"MANIFEST-000001": manifestEdit(10, 0, 11, 2, nil),
		"000010.log":      initialFrame,
	})

	store, err := OpenOSStore(dir)
	if err != nil {
		t.Fatalf("OpenOSStore: %v", err)
	}
	defer store.Close()

	appendedFrame := makeWALFrame(walFullType, makeWriteBatch(3, []wbOp{
		{recType: RecordTypeValue, key: []byte("k_appended"), val: []byte("v2_live")},
		{recType: RecordTypeDeletion, key: []byte("k_delete")},
	}))
	f, err := os.OpenFile(walPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, wErr := f.Write(appendedFrame)
	cErr := f.Close()
	if wErr != nil || cErr != nil {
		t.Fatalf("append wal: write=%v close=%v", wErr, cErr)
	}

	t.Run("OSStore", func(t *testing.T) { assertLiveAppendResult(t, store) })
	t.Run("StaleSizeStore", func(t *testing.T) {
		assertLiveAppendResult(t, &staleSizeOSStore{
			base:            store,
			staleSizeByName: map[string]int64{"000010.log": int64(len(initialFrame))},
		})
	})
}

func verifyTornFinalWAL(t *testing.T, validPrefix, tail []byte) {
	t.Helper()
	dir := t.TempDir()
	walBytes := append(append([]byte(nil), validPrefix...), tail...)
	writeStoreFiles(t, dir, map[string][]byte{
		"CURRENT":         []byte("MANIFEST-000001\n"),
		"MANIFEST-000001": manifestEdit(10, 0, 11, 2, nil),
		"000010.log":      walBytes,
	})

	store, err := OpenOSStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	valid := make(map[string]string)
	if _, err := WalkStore(context.Background(), store, Options{}, func(r Record) error {
		if r.CRCValid {
			valid[string(r.Key)] = string(r.Value)
		}
		return nil
	}); err != nil {
		t.Fatalf("WalkStore must not fail on torn final record: %v", err)
	}
	if valid["complete_1"] != "val_1" || valid["complete_2"] != "val_2" {
		t.Fatalf("complete records lost on torn tail: got %v", valid)
	}

	var walRecs []Record
	if err := ParseWAL(context.Background(), &memFile{data: walBytes}, int64(len(walBytes)), "000010.log", Options{}, func(r Record) error {
		walRecs = append(walRecs, r)
		return nil
	}); err != nil {
		t.Fatalf("ParseWAL must not fail on torn final record: %v", err)
	}
	if len(walRecs) < 2 || string(walRecs[0].Key) != "complete_1" || string(walRecs[1].Key) != "complete_2" {
		t.Fatalf("ParseWAL lost complete prefix records: %+v", walRecs)
	}
}

func TestLiveWALTornFinalRecordGracefulEOF(t *testing.T) {
	validPrefix := makeWALFrame(walFullType, makeWriteBatch(1, []wbOp{
		{recType: RecordTypeValue, key: []byte("complete_1"), val: []byte("val_1")},
		{recType: RecordTypeValue, key: []byte("complete_2"), val: []byte("val_2")},
	}))
	fullTail := makeWALFrame(walFullType, makeWriteBatch(3, []wbOp{
		{recType: RecordTypeValue, key: []byte("partial_key"), val: []byte("partial_value_payload")},
	}))
	fragTail := makeWALFrame(walFirstType, makeWriteBatch(3, []wbOp{
		{recType: RecordTypeValue, key: []byte("frag_key"), val: []byte("frag_val")},
	}))

	cases := []struct {
		name string
		tail []byte
	}{
		{name: "TruncatedHeader3Bytes", tail: fullTail[:3]},
		{name: "TruncatedFrameShortPayload", tail: fullTail[:14]},
		{name: "TruncatedMidOpPayload", tail: fullTail[:len(fullTail)-5]},
		{name: "UnterminatedFirstFragment", tail: fragTail},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			verifyTornFinalWAL(t, validPrefix, tc.tail)
		})
	}
}
