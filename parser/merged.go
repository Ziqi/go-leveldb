package parser

import (
	"container/heap"
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// RecordStream represents a pre-sorted stream of records (such as one SSTable
// or a sorted WAL snapshot) participating in a multi-level merge.
type RecordStream struct {
	Records []Record
	pos     int
}

func (s *RecordStream) valid() bool     { return s.pos < len(s.Records) }
func (s *RecordStream) current() Record { return s.Records[s.pos] }

// MergedIterator performs a k-way min-heap merge across multiple LevelDB tables
// and WAL streams ordered by a Comparator (such as BytewiseComparator or
// IDBComparator for Chromium idb_cmp1 stores).
type MergedIterator struct {
	cmp  Comparator
	heap mergedHeap
}

type mergedHeap struct {
	cmp     Comparator
	streams []*RecordStream
}

func (h mergedHeap) Len() int { return len(h.streams) }

func (h mergedHeap) Less(i, j int) bool {
	a := h.streams[i].current()
	b := h.streams[j].current()
	if c := h.cmp.Compare(a.Key, b.Key); c != 0 {
		return c < 0
	}
	return winnerBeats(coordForRecord(a), coordForRecord(b))
}

func (h mergedHeap) Swap(i, j int) {
	h.streams[i], h.streams[j] = h.streams[j], h.streams[i]
}

func (h *mergedHeap) Push(x any) {
	h.streams = append(h.streams, x.(*RecordStream))
}

func (h *mergedHeap) Pop() any {
	n := len(h.streams)
	item := h.streams[n-1]
	h.streams[n-1] = nil
	h.streams = h.streams[:n-1]
	return item
}

func coordForRecord(rec Record) winnerCoord {
	return winnerCoord{
		present:    true,
		seq:        rec.Sequence,
		recType:    rec.Type,
		sourceRank: sourceRankFor(rec.FileType, rec.Level),
		fileNum:    rec.FileNumber,
		file:       rec.File,
		offset:     rec.Offset,
		batchIndex: rec.BatchIndex,
	}
}

// NewMergedIterator initializes a k-way merged iterator over streams sorted by
// cmp. Nil cmp defaults to BytewiseComparator.
func NewMergedIterator(streams []*RecordStream, cmp Comparator) *MergedIterator {
	if cmp == nil {
		cmp = BytewiseComparator{}
	}
	it := &MergedIterator{
		cmp:  cmp,
		heap: mergedHeap{cmp: cmp},
	}
	for _, s := range streams {
		if s != nil && s.valid() {
			it.heap.streams = append(it.heap.streams, s)
		}
	}
	heap.Init(&it.heap)
	return it
}

// Next advances the merged iterator and returns the next record in comparator
// key order (newest version first for identical logical keys).
func (it *MergedIterator) Next() (Record, bool) {
	if it.heap.Len() == 0 {
		return Record{}, false
	}
	top := it.heap.streams[0]
	rec := top.current()
	top.pos++
	if top.valid() {
		heap.Fix(&it.heap, 0)
	} else {
		heap.Pop(&it.heap)
	}
	return rec, true
}

type manifestCandidate struct {
	entry FileEntry
	num   uint64
}

func listAndFilterStoreEntries(
	store Store,
	opts Options,
	storeWarn *warningTracker,
) ([]FileEntry, bool, error) {
	rawEntries, err := store.ListFiles()
	if err != nil {
		return nil, false, err
	}
	entries := make([]FileEntry, 0, len(rawEntries))
	for _, e := range rawEntries {
		if isSafeFlatName(e.Name) {
			entries = append(entries, e)
		}
	}
	sort.Slice(entries, func(i, j int) bool {
		pi := entries[i].Name == "CURRENT" || strings.HasPrefix(entries[i].Name, "MANIFEST-")
		pj := entries[j].Name == "CURRENT" || strings.HasPrefix(entries[j].Name, "MANIFEST-")
		if pi != pj {
			return pi
		}
		return entries[i].Name < entries[j].Name
	})
	if len(entries) <= opts.MaxFiles {
		return entries, false, nil
	}
	storeWarn.emit("STORE_MAX_FILES_EXCEEDED", 0, fmt.Sprintf("directory contains %d valid entries; capping at MaxFiles=%d", len(entries), opts.MaxFiles))
	return entries[:opts.MaxFiles], true, nil
}

func collectStoreFilesForMerge(
	ctx context.Context,
	store Store,
	opts Options,
	summary *StoreSummary,
	storeWarn *warningTracker,
) ([]storeFile, *ManifestState, bool, error) {
	entries, truncated, err := listAndFilterStoreEntries(store, opts, storeWarn)
	if err != nil {
		return nil, nil, false, err
	}
	var (
		hasCurrent   bool
		currentEntry FileEntry
		manifests    []struct {
			entry FileEntry
			num   uint64
		}
		dataFiles []storeFile
		nameMap   = make(map[string]FileEntry, len(entries))
	)
	for _, e := range entries {
		nameMap[e.Name] = e
		if e.Name == "CURRENT" {
			hasCurrent, currentEntry = true, e
		} else if mNum, ok := parseManifestFilename(e.Name); ok {
			manifests = append(manifests, manifestCandidate{entry: e, num: mNum})
		} else if fNum, fType, ok := parseStoreDataFilename(e.Name); ok {
			dataFiles = append(dataFiles, storeFile{name: e.Name, size: e.Size, fileNum: fNum, fileType: fType, level: -1})
		}
	}
	sort.Slice(manifests, func(i, j int) bool { return manifests[i].num < manifests[j].num })
	sort.Slice(dataFiles, func(i, j int) bool {
		if dataFiles[i].fileNum != dataFiles[j].fileNum {
			return dataFiles[i].fileNum < dataFiles[j].fileNum
		}
		return dataFiles[i].name < dataFiles[j].name
	})

	mState := resolveAndParseManifest(ctx, store, hasCurrent, currentEntry, manifests, nameMap, opts, &summary.WarningsEmitted)
	applyManifestSummary(summary, mState)
	active, incomplete := partitionActiveFiles(dataFiles, mState, summary, storeWarn, truncated)
	return active, mState, incomplete, nil
}

func applyManifestSummary(summary *StoreSummary, mState *ManifestState) {
	summary.CurrentManifest = mState.ManifestFile
	summary.Comparator = mState.Comparator
	summary.LogNumber = mState.LogNumber
	summary.PrevLogNumber = mState.PrevLogNumber
	summary.NextFileNumber = mState.NextFileNumber
	summary.LastSequence = mState.LastSequence
	summary.ManifestIndeterminate = mState.Indeterminate
}

func partitionActiveFiles(
	dataFiles []storeFile,
	mState *ManifestState,
	summary *StoreSummary,
	storeWarn *warningTracker,
	truncated bool,
) ([]storeFile, bool) {
	var (
		active       []storeFile
		seenActive   = make(map[uint64]bool, len(mState.ActiveFiles))
		hasActiveLog bool
		hasPrevLog   bool
	)
	for _, f := range dataFiles {
		if mState.Indeterminate {
			active = append(active, f)
			continue
		}
		if f.fileType == "log" {
			hasActiveLog = hasActiveLog || f.fileNum == mState.LogNumber
			hasPrevLog = hasPrevLog || (mState.PrevLogNumber != 0 && f.fileNum == mState.PrevLogNumber)
			if f.fileNum >= mState.LogNumber || (mState.PrevLogNumber != 0 && f.fileNum == mState.PrevLogNumber) {
				f.inManifest = true
				active = append(active, f)
				summary.ActiveLogs++
			} else {
				summary.OrphanFiles++
			}
			continue
		}
		if lvl, ok := mState.ActiveFiles[f.fileNum]; ok {
			f.inManifest, f.level = true, lvl
			seenActive[f.fileNum] = true
			active = append(active, f)
			summary.ActiveSSTables++
		} else {
			summary.OrphanFiles++
		}
	}
	incomplete := truncated || checkMissingActiveFiles(mState, seenActive, hasActiveLog, hasPrevLog, storeWarn)
	return active, incomplete
}

func checkMissingActiveFiles(
	mState *ManifestState,
	seenActive map[uint64]bool,
	hasActiveLog, hasPrevLog bool,
	storeWarn *warningTracker,
) bool {
	if mState.Indeterminate {
		return false
	}
	missing := false
	for fNum := range mState.ActiveFiles {
		if !seenActive[fNum] {
			missing = true
			storeWarn.emit("MANIFEST_MISSING_ACTIVE_TABLE", 0, fmt.Sprintf("active SSTable %06d referenced in MANIFEST is missing from store", fNum))
		}
	}
	if mState.LogNumber > 0 && !hasActiveLog {
		missing = true
		storeWarn.emit("MANIFEST_MISSING_ACTIVE_WAL", 0, fmt.Sprintf("active WAL %06d.log referenced in MANIFEST is missing from store", mState.LogNumber))
	}
	if mState.PrevLogNumber > 0 && !hasPrevLog {
		missing = true
		storeWarn.emit("MANIFEST_MISSING_ACTIVE_WAL", 0, fmt.Sprintf("active PrevLogNumber WAL %06d.log referenced in MANIFEST is missing from store", mState.PrevLogNumber))
	}
	return missing
}

func sortRecordsForMerge(recs []Record, cmp Comparator) {
	sort.Slice(recs, func(i, j int) bool {
		if c := cmp.Compare(recs[i].Key, recs[j].Key); c != 0 {
			return c < 0
		}
		return winnerBeats(coordForRecord(recs[i]), coordForRecord(recs[j]))
	})
}

func isSortedForMerge(recs []Record, cmp Comparator) bool {
	for i := 1; i < len(recs); i++ {
		c := cmp.Compare(recs[i-1].Key, recs[i].Key)
		if c > 0 {
			return false
		}
		if c == 0 && winnerBeats(coordForRecord(recs[i]), coordForRecord(recs[i-1])) {
			return false
		}
	}
	return true
}

// WalkStoreMerged merges active SSTables across L0/L1/L2/... and active WALs
// in exact comparator order (selecting IDBComparator automatically when the
// MANIFEST specifies idb_cmp1), streaming reconciled records to emit without
// dropping or duplicating keys across levels.
func WalkStoreMerged(
	ctx context.Context,
	store Store,
	opts Options,
	emit func(Record) error,
) (*StoreSummary, error) {
	opts = opts.withDefaults()
	summary := &StoreSummary{}
	storeWarn := newWarningTracker("", opts, &summary.WarningsEmitted)

	activeFiles, mState, activeIncomplete, err := collectStoreFilesForMerge(ctx, store, opts, summary, storeWarn)
	if err != nil {
		return summary, err
	}
	cmp := ComparatorByName(mState.Comparator)
	streams := make([]*RecordStream, 0, len(activeFiles))

	for i := range activeFiles {
		if err := ctx.Err(); err != nil {
			return summary, err
		}
		f := &activeFiles[i]
		fWarn := newWarningTracker(f.name, opts, &summary.WarningsEmitted)
		var recs []Record
		sErr := scanSingleFile(ctx, store, f, false, opts, fWarn, func(rec Record) error {
			recs = append(recs, rec)
			return nil
		})
		if sErr != nil {
			if errors.Is(sErr, context.Canceled) || errors.Is(sErr, context.DeadlineExceeded) {
				return summary, sErr
			}
			activeIncomplete = true
		}
		if fWarn.count > 0 {
			activeIncomplete = true
		}
		if len(recs) == 0 {
			continue
		}
		if f.fileType == "log" || !isSortedForMerge(recs, cmp) {
			sortRecordsForMerge(recs, cmp)
		}
		streams = append(streams, &RecordStream{Records: recs})
	}

	return emitMergedStream(ctx, NewMergedIterator(streams, cmp), cmp, mState.Indeterminate, activeIncomplete, opts.RawOnly, summary, emit)
}

func emitMergedStream(
	ctx context.Context,
	it *MergedIterator,
	cmp Comparator,
	manifestIndet bool,
	activeIncomplete bool,
	rawOnly bool,
	summary *StoreSummary,
	emit func(Record) error,
) (*StoreSummary, error) {
	var (
		hasGroup      bool
		groupKey      []byte
		groupWinnerOk bool
		groupWinner   Record
	)
	for {
		if err := ctx.Err(); err != nil {
			return summary, err
		}
		rec, ok := it.Next()
		if !ok {
			return summary, nil
		}
		if !hasGroup || cmp.Compare(rec.Key, groupKey) != 0 {
			hasGroup = true
			groupKey = rec.Key
			groupWinnerOk = false
		}
		rec.Status = classifyMergedRecord(rec, rawOnly, manifestIndet, activeIncomplete, &groupWinnerOk, &groupWinner)
		summary.RecordsEmitted++
		if emit != nil {
			if err := emit(rec); err != nil {
				return summary, err
			}
		}
	}
}

func classifyMergedRecord(
	rec Record,
	rawOnly bool,
	manifestIndet bool,
	activeIncomplete bool,
	hasWinner *bool,
	winner *Record,
) LivenessStatus {
	if rawOnly {
		return StatusUnclassified
	}
	if manifestIndet {
		return StatusIndeterminate
	}
	if !rec.InManifest {
		return StatusOrphaned
	}
	if !rec.CRCValid || !rec.SequenceValid || (rec.Type != RecordTypeValue && rec.Type != RecordTypeDeletion) {
		return StatusIndeterminate
	}
	if !*hasWinner {
		*hasWinner = true
		*winner = rec
		if rec.Type == RecordTypeValue {
			if activeIncomplete {
				return StatusIndeterminate
			}
			return StatusLive
		}
		return StatusDeleted
	}
	if rec.Type == RecordTypeDeletion || winner.Type == RecordTypeDeletion {
		return StatusDeleted
	}
	return StatusSuperseded
}
