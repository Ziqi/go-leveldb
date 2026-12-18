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
		rel, err := filepath.Rel(root, p)
		if err != nil || rel == "." {
			return err
		}
		if d.IsDir() {
			digests[rel] = "dir"
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		digests[rel] = hex.EncodeToString(sum[:])
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return digests
}

func writeStoreFiles(t *testing.T, dir string, files map[string][]byte) {
	t.Helper()
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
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
		t.Fatal(err)
	}
	defer store.Close()

	for _, rawOnly := range []bool{false, true} {
		var count int
		if _, err := WalkStore(context.Background(), store, Options{RawOnly: rawOnly}, func(Record) error {
			count++
			return nil
		}); err != nil || count != 4 {
			t.Fatalf("WalkStore(raw=%v): count=%d err=%v", rawOnly, count, err)
		}
	}
	if after := snapshotDirSHA256(t, dir); !reflect.DeepEqual(before, after) {
		t.Fatalf("directory mutated during read-only scan: before=%v after=%v", before, after)
	}
}

type staleSizeOSStore struct {
	base  *OSStore
	stale map[string]int64
}

func (s *staleSizeOSStore) ListFiles() ([]FileEntry, error) {
	entries, err := s.base.ListFiles()
	for i := range entries {
		if sz, ok := s.stale[entries[i].Name]; ok {
			entries[i].Size = sz
		}
	}
	return entries, err
}

func (s *staleSizeOSStore) Open(name string) (FileHandle, int64, error) {
	fh, sz, err := s.base.Open(name)
	if forced, ok := s.stale[name]; ok && err == nil {
		return fh, forced, nil
	}
	return fh, sz, err
}

func TestOSStoreLiveAppendAndTornFinalWAL(t *testing.T) {
	dir := t.TempDir()
	initial := makeWALFrame(walFullType, makeWriteBatch(1, []wbOp{
		{recType: RecordTypeValue, key: []byte("k_keep"), val: []byte("v1")},
		{recType: RecordTypeValue, key: []byte("k_delete"), val: []byte("before_del")},
	}))
	writeStoreFiles(t, dir, map[string][]byte{
		"CURRENT":         []byte("MANIFEST-000001\n"),
		"MANIFEST-000001": manifestEdit(10, 0, 11, 2, nil),
		"000010.log":      initial,
	})
	store, err := OpenOSStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	appended := makeWALFrame(walFullType, makeWriteBatch(3, []wbOp{
		{recType: RecordTypeValue, key: []byte("k_appended"), val: []byte("v2_live")},
		{recType: RecordTypeDeletion, key: []byte("k_delete")},
	}))
	f, err := os.OpenFile(filepath.Join(dir, "000010.log"), os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, wErr := f.Write(appended)
	if cErr := f.Close(); wErr != nil || cErr != nil {
		t.Fatalf("append: write=%v close=%v", wErr, cErr)
	}

	stale := &staleSizeOSStore{base: store, stale: map[string]int64{"CURRENT": 0, "MANIFEST-000001": 0, "000010.log": int64(len(initial))}}
	for _, tc := range []struct {
		name string
		st   Store
	}{
		{"OSStore", store},
		{"StaleSizeStore", stale},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var recs []Record
			if _, err := WalkStore(context.Background(), tc.st, Options{}, func(r Record) error {
				recs = append(recs, r)
				return nil
			}); err != nil || len(recs) != 4 {
				t.Fatalf("WalkStore: len=%d err=%v", len(recs), err)
			}
			if statusFor(t, recs, "000010.log", "k_keep", 1) != StatusLive ||
				statusFor(t, recs, "000010.log", "k_appended", 3) != StatusLive ||
				statusFor(t, recs, "000010.log", "k_delete", 2) != StatusDeleted {
				t.Fatalf("unexpected statuses: %+v", recs)
			}
		})
	}

	fullTail := makeWALFrame(walFullType, makeWriteBatch(5, []wbOp{{recType: RecordTypeValue, key: []byte("partial"), val: []byte("partial_value_payload")}}))
	fragTail := makeWALFrame(walFirstType, makeWriteBatch(5, []wbOp{{recType: RecordTypeValue, key: []byte("frag"), val: []byte("frag_val")}}))
	for _, tc := range []struct {
		name string
		tail []byte
	}{
		{"TruncatedHeader3Bytes", fullTail[:3]},
		{"TruncatedShortPayload", fullTail[:14]},
		{"TruncatedMidPayload", fullTail[:len(fullTail)-5]},
		{"UnterminatedFirstFragment", fragTail},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wal := append(append([]byte(nil), initial...), tc.tail...)
			if err := os.WriteFile(filepath.Join(dir, "000010.log"), wal, 0o600); err != nil {
				t.Fatal(err)
			}
			got := make(map[string]string)
			opts := Options{OnWarning: func(w Warning) {
				if w.Code == "FILE_PARSE_ERROR" {
					t.Errorf("unexpected FILE_PARSE_ERROR on torn tail: %+v", w)
				}
			}}
			if _, err := WalkStore(context.Background(), store, opts, func(r Record) error {
				if r.CRCValid {
					got[string(r.Key)] = string(r.Value)
				}
				return nil
			}); err != nil || got["k_keep"] != "v1" || got["k_delete"] != "before_del" {
				t.Fatalf("WalkStore torn tail: err=%v got=%v", err, got)
			}
		})
	}
}
