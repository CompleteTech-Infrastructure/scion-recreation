//go:build darwin || linux

// Package cache provides a bounded, two-tier (memory + disk) store for
// verified immutable canonical objects. Callers must authorize every request
// and existence response before querying or serving from this cache.
package cache

import (
	"bytes"
	"container/list"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"canopy.local/canopy/internal/model"
)

const (
	// MaxAllowedObjectBytes caps the size of any single cached canonical frame.
	MaxAllowedObjectBytes uint64 = 64 << 20
	// DefaultRecoveryBatch bounds per-step staging cleanup during OpenStore.
	DefaultRecoveryBatch = 256

	diskFilePrefix = "obj-v1-"
)

var (
	ErrInvalidArgument   = errors.New("invalid cache argument")
	ErrNotFound          = errors.New("cache object not found")
	ErrCorruptData       = errors.New("corrupt cache object")
	ErrResourceExhausted = errors.New("cache capacity or disk space exhausted")
	ErrUnavailable       = errors.New("cache storage unavailable")
	ErrClosed            = errors.New("cache store closed")
	ErrBusy              = errors.New("cache store busy")
)

// TierHit identifies which cache tier satisfied a Get call.
type TierHit uint8

const (
	HitNone TierHit = iota
	HitMemory
	HitDisk
)

// Options configures independent memory and disk byte quotas and bounds.
type Options struct {
	MaxMemoryBytes uint64
	MaxDiskBytes   uint64
	MaxObjectBytes uint64
	RecoveryBatch  int
}

// Stats reports current byte usage and eviction counters across tiers.
type Stats struct {
	MemoryBytes     uint64
	MemoryEntries   int
	MemoryEvictions uint64
	DiskBytes       uint64
	DiskEntries     int
	DiskEvictions   uint64
}

// PutResult describes which tiers retained a verified object and any evictions.
type PutResult struct {
	StoredMemory    bool
	StoredDisk      bool
	MemoryEvictions uint64
	DiskEvictions   uint64
	FrameBytes      uint64
}

type diskOps struct {
	write  func(*os.File, []byte) (int, error)
	rename func(string, string) error
	sync   func(*os.File) error
}

type memEntry struct {
	id   model.TypedID
	data []byte
	size uint64
	elem *list.Element
}

type diskEntry struct {
	id            model.TypedID
	filename      string
	seq           uint64
	size          uint64
	pins          int
	pendingUnlink bool
	elem          *list.Element
}

// Store caches verified immutable canonical objects across independent bounded
// memory and private 0700 disk tiers.
type Store struct {
	opts Options
	ops  diskOps

	lifeMu  sync.Mutex
	active  int
	closing bool
	closed  bool

	memMu        sync.Mutex
	memMap       map[model.TypedID]*memEntry
	memLRU       *list.List
	memBytes     uint64
	memEvictions uint64

	diskMu        sync.Mutex
	diskPath      string
	root          *os.Root
	staging       *os.Root
	dir           *os.File
	stage         *os.File
	diskMap       map[model.TypedID]*diskEntry
	diskLRU       *list.List
	diskBytes     uint64
	diskEvictions uint64
	nextSeq       uint64
}

// OpenStore opens a bounded two-tier object cache. When opts.MaxDiskBytes > 0,
// diskDir must name a private 0700 directory (isolated from any workspace).
func OpenStore(diskDir string, opts Options) (*Store, error) {
	return openStore(diskDir, opts, diskOps{})
}

func openStore(diskDir string, opts Options, ops diskOps) (_ *Store, err error) {
	if opts.MaxObjectBytes == 0 || opts.MaxObjectBytes > MaxAllowedObjectBytes {
		return nil, ErrInvalidArgument
	}
	if opts.MaxMemoryBytes == 0 && opts.MaxDiskBytes == 0 {
		return nil, ErrInvalidArgument
	}
	if opts.MaxMemoryBytes > math.MaxInt64 || opts.MaxDiskBytes > math.MaxInt64 {
		return nil, ErrInvalidArgument
	}
	if opts.MaxDiskBytes > 0 {
		if diskDir == "" || opts.RecoveryBatch <= 0 {
			return nil, ErrInvalidArgument
		}
	} else if diskDir != "" {
		return nil, ErrInvalidArgument
	}

	s := &Store{
		opts:    opts,
		ops:     ops,
		memMap:  make(map[model.TypedID]*memEntry),
		memLRU:  list.New(),
		diskMap: make(map[model.TypedID]*diskEntry),
		diskLRU: list.New(),
		nextSeq: 1,
	}

	if opts.MaxDiskBytes == 0 {
		return s, nil
	}

	defer func() {
		if err != nil {
			_ = s.closeDiskHandles()
		}
	}()

	s.diskPath = diskDir
	s.dir, err = os.OpenFile(diskDir, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if err != nil {
		return nil, cacheDiskError(err)
	}
	info, err := s.dir.Stat()
	if err != nil {
		return nil, cacheDiskError(err)
	}
	if !cacheSecureMode(info, os.ModeDir|0700, true) {
		return nil, ErrUnavailable
	}
	s.root, err = os.OpenRoot(diskDir)
	if err != nil {
		return nil, cacheDiskError(err)
	}
	if err = s.root.Mkdir(".staging", 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, cacheDiskError(err)
	}
	s.stage, err = cacheOpenAt(s.root, ".staging", os.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		return nil, cacheDiskError(err)
	}
	s.staging, err = s.root.OpenRoot(".staging")
	if err != nil {
		return nil, cacheDiskError(err)
	}
	if err = s.checkDiskDirs(); err != nil {
		return nil, err
	}
	if err = s.recoverDisk(); err != nil {
		return nil, err
	}
	if err = s.syncFile(s.dir); err != nil {
		return nil, cacheDiskError(err)
	}
	return s, nil
}

func (s *Store) closeDiskHandles() error {
	var errs []error
	for _, f := range []*os.File{s.stage, s.dir} {
		if f != nil {
			errs = append(errs, f.Close())
		}
	}
	for _, r := range []*os.Root{s.staging, s.root} {
		if r != nil {
			errs = append(errs, r.Close())
		}
	}
	return cacheDiskError(errors.Join(errs...))
}

// Close closes the cache store cleanly once no operations are in flight.
func (s *Store) Close() error {
	if s == nil {
		return ErrInvalidArgument
	}
	s.lifeMu.Lock()
	if s.closed {
		s.lifeMu.Unlock()
		return nil
	}
	if s.active != 0 {
		s.closing = true
		s.lifeMu.Unlock()
		return ErrBusy
	}
	s.closing = true
	s.closed = true
	s.lifeMu.Unlock()

	s.memMu.Lock()
	s.memMap = nil
	s.memLRU = nil
	s.memBytes = 0
	s.memMu.Unlock()

	s.diskMu.Lock()
	err := s.closeDiskHandles()
	s.diskMap = nil
	s.diskLRU = nil
	s.diskBytes = 0
	s.diskMu.Unlock()
	return err
}

func (s *Store) enterOp(ctx context.Context) error {
	if s == nil {
		return ErrInvalidArgument
	}
	if ctx == nil {
		return ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s.lifeMu.Lock()
	defer s.lifeMu.Unlock()
	if s.closed || s.closing {
		return ErrClosed
	}
	s.active++
	return nil
}

func (s *Store) leaveOp() {
	s.lifeMu.Lock()
	s.active--
	s.lifeMu.Unlock()
}

// Stats returns a consistent snapshot of memory and disk tier usage.
func (s *Store) Stats() Stats {
	if s == nil {
		return Stats{}
	}
	var st Stats
	s.memMu.Lock()
	if s.memMap != nil {
		st.MemoryBytes = s.memBytes
		st.MemoryEntries = len(s.memMap)
		st.MemoryEvictions = s.memEvictions
	}
	s.memMu.Unlock()

	s.diskMu.Lock()
	if s.diskMap != nil {
		st.DiskBytes = s.diskBytes
		st.DiskEntries = len(s.diskMap)
		st.DiskEvictions = s.diskEvictions
	}
	s.diskMu.Unlock()
	return st
}

// PutBlob verifies payload against expected and caches its canonical frame.
func (s *Store) PutBlob(ctx context.Context, expected model.BlobID, payload []byte) (PutResult, error) {
	if err := s.enterOp(ctx); err != nil {
		return PutResult{}, err
	}
	defer s.leaveOp()

	if err := expected.Validate(); err != nil {
		return PutResult{}, ErrInvalidArgument
	}
	payloadLen := uint64(len(payload))
	if payloadLen > math.MaxUint64-22 || payloadLen+22 > s.opts.MaxObjectBytes {
		return PutResult{}, ErrResourceExhausted
	}
	var buf bytes.Buffer
	buf.Grow(int(payloadLen) + 22)
	if err := model.EncodeBlob(ctx, &buf, payloadLen, bytes.NewReader(payload)); err != nil {
		if ctx.Err() != nil {
			return PutResult{}, ctx.Err()
		}
		return PutResult{}, ErrInvalidArgument
	}
	frame := buf.Bytes()
	if sha256.Sum256(frame) != expected.TypedID().Digest() {
		return PutResult{}, ErrCorruptData
	}
	return s.putVerifiedFrame(ctx, expected.TypedID(), frame)
}

// PutFrame verifies a complete canonical frame against id before caching it in
// memory and/or disk tiers according to each tier's independent byte quota.
func (s *Store) PutFrame(ctx context.Context, id model.TypedID, frame []byte) (PutResult, error) {
	if err := s.enterOp(ctx); err != nil {
		return PutResult{}, err
	}
	defer s.leaveOp()

	if err := id.Validate(); err != nil {
		return PutResult{}, ErrInvalidArgument
	}
	if uint64(len(frame)) == 0 || uint64(len(frame)) > s.opts.MaxObjectBytes {
		return PutResult{}, ErrResourceExhausted
	}
	if err := verifyCanonicalFrame(ctx, id, frame, s.opts.MaxObjectBytes); err != nil {
		return PutResult{}, err
	}
	return s.putVerifiedFrame(ctx, id, bytes.Clone(frame))
}

func (s *Store) putVerifiedFrame(ctx context.Context, id model.TypedID, ownedFrame []byte) (PutResult, error) {
	size := uint64(len(ownedFrame))
	res := PutResult{FrameBytes: size}

	if s.opts.MaxMemoryBytes > 0 && size <= s.opts.MaxMemoryBytes {
		evicted := s.putMemory(id, ownedFrame)
		res.StoredMemory = true
		res.MemoryEvictions = evicted
	}

	if s.opts.MaxDiskBytes > 0 && size <= s.opts.MaxDiskBytes {
		evicted, err := s.putDisk(ctx, id, ownedFrame)
		if err != nil {
			return res, err
		}
		res.StoredDisk = true
		res.DiskEvictions = evicted
	}
	return res, nil
}

// GetFrame returns a verified owned copy of the canonical frame for id.
// On disk corruption, the corrupt entry is evicted/unlinked and ErrCorruptData is returned.
func (s *Store) GetFrame(ctx context.Context, id model.TypedID) ([]byte, TierHit, error) {
	if err := s.enterOp(ctx); err != nil {
		return nil, HitNone, err
	}
	defer s.leaveOp()

	if err := id.Validate(); err != nil {
		return nil, HitNone, ErrInvalidArgument
	}

	if data, ok := s.getMemory(id); ok {
		if err := verifyCanonicalFrame(ctx, id, data, s.opts.MaxObjectBytes); err != nil {
			s.evictMemoryKey(id)
			return nil, HitNone, err
		}
		return data, HitMemory, nil
	}

	if s.opts.MaxDiskBytes == 0 {
		return nil, HitNone, ErrNotFound
	}

	data, err := s.getDisk(ctx, id)
	if err != nil {
		return nil, HitNone, err
	}
	if s.opts.MaxMemoryBytes > 0 && uint64(len(data)) <= s.opts.MaxMemoryBytes {
		s.putMemory(id, bytes.Clone(data))
	}
	return data, HitDisk, nil
}

// GetBlobPayload returns the verified raw payload bytes for a cached BlobID.
func (s *Store) GetBlobPayload(ctx context.Context, id model.BlobID) ([]byte, TierHit, error) {
	if err := id.Validate(); err != nil {
		return nil, HitNone, ErrInvalidArgument
	}
	frame, hit, err := s.GetFrame(ctx, id.TypedID())
	if err != nil {
		return nil, HitNone, err
	}
	if len(frame) < 22 {
		return nil, HitNone, ErrCorruptData
	}
	return frame[22:], hit, nil
}

// EvictMemory removes id from the memory tier only, leaving the disk tier intact.
func (s *Store) EvictMemory(id model.TypedID) bool {
	if s == nil || id.Validate() != nil {
		return false
	}
	return s.evictMemoryKey(id)
}

func (s *Store) putMemory(id model.TypedID, owned []byte) uint64 {
	size := uint64(len(owned))
	s.memMu.Lock()
	defer s.memMu.Unlock()
	if s.memMap == nil || size > s.opts.MaxMemoryBytes {
		return 0
	}
	if existing, ok := s.memMap[id]; ok {
		s.memLRU.MoveToFront(existing.elem)
		return 0
	}
	var evicted uint64
	for s.memBytes+size > s.opts.MaxMemoryBytes {
		tail := s.memLRU.Back()
		if tail == nil {
			break
		}
		vic := tail.Value.(*memEntry)
		s.memLRU.Remove(tail)
		delete(s.memMap, vic.id)
		s.memBytes -= vic.size
		s.memEvictions++
		evicted++
	}
	e := &memEntry{id: id, data: owned, size: size}
	e.elem = s.memLRU.PushFront(e)
	s.memMap[id] = e
	s.memBytes += size
	return evicted
}

func (s *Store) getMemory(id model.TypedID) ([]byte, bool) {
	s.memMu.Lock()
	defer s.memMu.Unlock()
	if s.memMap == nil {
		return nil, false
	}
	e, ok := s.memMap[id]
	if !ok {
		return nil, false
	}
	s.memLRU.MoveToFront(e.elem)
	return bytes.Clone(e.data), true
}

func (s *Store) evictMemoryKey(id model.TypedID) bool {
	s.memMu.Lock()
	defer s.memMu.Unlock()
	if s.memMap == nil {
		return false
	}
	e, ok := s.memMap[id]
	if !ok {
		return false
	}
	s.memLRU.Remove(e.elem)
	delete(s.memMap, id)
	s.memBytes -= e.size
	s.memEvictions++
	return true
}

func (s *Store) putDisk(ctx context.Context, id model.TypedID, frame []byte) (uint64, error) {
	size := uint64(len(frame))

	// Fast check before staging disk write.
	s.diskMu.Lock()
	if s.diskMap == nil {
		s.diskMu.Unlock()
		return 0, ErrClosed
	}
	if existing, ok := s.diskMap[id]; ok {
		s.diskLRU.MoveToFront(existing.elem)
		s.diskMu.Unlock()
		return 0, nil
	}
	s.diskMu.Unlock()

	tmpName, err := randomTempName()
	if err != nil {
		return 0, ErrUnavailable
	}
	f, err := cacheOpenAt(s.staging, tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0400)
	if err != nil {
		return 0, cacheDiskError(err)
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = s.staging.Remove(tmpName)
		}
	}()

	if err = s.writeAll(ctx, f, frame); err != nil {
		_ = f.Close()
		return 0, err
	}
	if err = s.syncFile(f); err != nil {
		_ = f.Close()
		return 0, cacheDiskError(err)
	}
	if err = f.Close(); err != nil {
		return 0, cacheDiskError(err)
	}

	s.diskMu.Lock()
	defer s.diskMu.Unlock()
	if s.diskMap == nil {
		return 0, ErrClosed
	}
	if existing, ok := s.diskMap[id]; ok {
		s.diskLRU.MoveToFront(existing.elem)
		return 0, nil
	}

	var evicted uint64
	for s.diskBytes+size > s.opts.MaxDiskBytes {
		tail := s.diskLRU.Back()
		if tail == nil {
			break
		}
		vic := tail.Value.(*diskEntry)
		s.removeDiskEntryLocked(vic)
		evicted++
	}

	seq := s.nextSeq
	s.nextSeq++
	finalName := diskFileName(id, seq)
	if err = s.renameToRoot(tmpName, finalName); err != nil {
		return evicted, cacheDiskError(err)
	}
	cleanupTmp = false
	if err = s.syncFile(s.dir); err != nil {
		_ = s.root.Remove(finalName)
		return evicted, cacheDiskError(err)
	}

	entry := &diskEntry{
		id:       id,
		filename: finalName,
		seq:      seq,
		size:     size,
	}
	entry.elem = s.diskLRU.PushFront(entry)
	s.diskMap[id] = entry
	s.diskBytes += size
	return evicted, nil
}

func (s *Store) getDisk(ctx context.Context, id model.TypedID) ([]byte, error) {
	s.diskMu.Lock()
	if s.diskMap == nil {
		s.diskMu.Unlock()
		return nil, ErrClosed
	}
	entry, ok := s.diskMap[id]
	if !ok {
		s.diskMu.Unlock()
		return nil, ErrNotFound
	}
	entry.pins++
	s.diskLRU.MoveToFront(entry.elem)
	filename := entry.filename
	s.diskMu.Unlock()

	defer s.unpinDiskEntry(entry)

	f, err := cacheOpenAt(s.root, filename, os.O_RDONLY, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			s.quarantineDiskEntry(entry)
			return nil, ErrNotFound
		}
		return nil, cacheDiskError(err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, cacheDiskError(err)
	}
	if !cacheSecureMode(info, 0400, false) || info.Size() < 0 || uint64(info.Size()) != entry.size || uint64(info.Size()) > s.opts.MaxObjectBytes {
		s.quarantineDiskEntry(entry)
		return nil, ErrCorruptData
	}

	data, err := readAllBounded(ctx, f, entry.size)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		s.quarantineDiskEntry(entry)
		return nil, ErrCorruptData
	}
	if err := verifyCanonicalFrame(ctx, id, data, s.opts.MaxObjectBytes); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		s.quarantineDiskEntry(entry)
		return nil, ErrCorruptData
	}
	return data, nil
}

func (s *Store) removeDiskEntryLocked(entry *diskEntry) {
	s.diskLRU.Remove(entry.elem)
	delete(s.diskMap, entry.id)
	s.diskBytes -= entry.size
	s.diskEvictions++
	if entry.pins == 0 {
		_ = s.root.Remove(entry.filename)
	} else {
		entry.pendingUnlink = true
	}
}

func (s *Store) unpinDiskEntry(entry *diskEntry) {
	s.diskMu.Lock()
	defer s.diskMu.Unlock()
	entry.pins--
	if entry.pins == 0 && entry.pendingUnlink && s.root != nil {
		entry.pendingUnlink = false
		_ = s.root.Remove(entry.filename)
	}
}

func (s *Store) quarantineDiskEntry(entry *diskEntry) {
	s.diskMu.Lock()
	defer s.diskMu.Unlock()
	if cur, ok := s.diskMap[entry.id]; ok && cur == entry {
		s.removeDiskEntryLocked(entry)
	} else if entry.pins == 1 && !entry.pendingUnlink {
		entry.pendingUnlink = true
	}
}

func (s *Store) checkDiskDirs() error {
	a, e1 := s.dir.Stat()
	b, e2 := os.Lstat(s.diskPath)
	c, e3 := s.root.Lstat(".")
	d, e4 := s.stage.Stat()
	e, e5 := s.root.Lstat(".staging")
	f, e6 := s.staging.Lstat(".")
	if err := errors.Join(e1, e2, e3, e4, e5, e6); err != nil {
		return cacheDiskError(err)
	}
	if !cacheSecureMode(a, os.ModeDir|0700, true) || !cacheSecureMode(b, os.ModeDir|0700, true) ||
		!os.SameFile(a, b) || !os.SameFile(a, c) ||
		!cacheSecureMode(d, os.ModeDir|0700, true) || !cacheSecureMode(e, os.ModeDir|0700, true) ||
		!os.SameFile(d, e) || !os.SameFile(d, f) {
		return ErrUnavailable
	}
	return nil
}

func (s *Store) recoverDisk() error {
	for {
		entries, err := s.stage.ReadDir(s.opts.RecoveryBatch)
		for _, entry := range entries {
			info, e := s.staging.Lstat(entry.Name())
			if e != nil {
				return cacheDiskError(e)
			}
			if !isTempName(entry.Name()) || (!cacheSecureMode(info, 0400, false) && !cacheSecureMode(info, 0600, false)) {
				return ErrCorruptData
			}
			if e = s.staging.Remove(entry.Name()); e != nil {
				return cacheDiskError(e)
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return cacheDiskError(err)
		}
	}
	if err := s.syncFile(s.stage); err != nil {
		return cacheDiskError(err)
	}

	// Re-index existing valid cache entries while keeping diskBytes <= MaxDiskBytes.
	for {
		entries, err := s.dir.ReadDir(s.opts.RecoveryBatch)
		for _, entry := range entries {
			name := entry.Name()
			if name == ".staging" {
				continue
			}
			id, seq, ok := parseDiskFileName(name)
			if !ok {
				_ = s.root.Remove(name)
				continue
			}
			info, e := s.root.Lstat(name)
			if e != nil {
				return cacheDiskError(e)
			}
			if !cacheSecureMode(info, 0400, false) || info.Size() <= 0 || uint64(info.Size()) > s.opts.MaxObjectBytes || uint64(info.Size()) > s.opts.MaxDiskBytes {
				_ = s.root.Remove(name)
				continue
			}
			if seq >= s.nextSeq {
				s.nextSeq = seq + 1
			}
			if prev, dup := s.diskMap[id]; dup {
				if seq > prev.seq {
					s.removeDiskEntryLocked(prev)
				} else {
					_ = s.root.Remove(name)
					continue
				}
			}
			de := &diskEntry{
				id:       id,
				filename: name,
				seq:      seq,
				size:     uint64(info.Size()),
			}
			de.elem = s.diskLRU.PushFront(de)
			s.diskMap[id] = de
			s.diskBytes += de.size
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return cacheDiskError(err)
		}
	}
	for s.diskBytes > s.opts.MaxDiskBytes {
		tail := s.diskLRU.Back()
		if tail == nil {
			break
		}
		s.removeDiskEntryLocked(tail.Value.(*diskEntry))
	}
	return nil
}

func (s *Store) writeAll(ctx context.Context, f *os.File, data []byte) error {
	for len(data) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		var n int
		var err error
		if s.ops.write != nil {
			n, err = s.ops.write(f, data)
		} else {
			n, err = f.Write(data)
		}
		if err != nil {
			return cacheDiskError(err)
		}
		if n <= 0 {
			return ErrUnavailable
		}
		data = data[n:]
	}
	return nil
}

func (s *Store) renameToRoot(tmpName, finalName string) error {
	if s.ops.rename != nil {
		return s.ops.rename(tmpName, finalName)
	}
	return s.root.Rename(".staging/"+tmpName, finalName)
}

func (s *Store) syncFile(f *os.File) error {
	if s.ops.sync != nil {
		return s.ops.sync(f)
	}
	return f.Sync()
}

func verifyCanonicalFrame(ctx context.Context, id model.TypedID, frame []byte, maxBytes uint64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if uint64(len(frame)) == 0 || uint64(len(frame)) > maxBytes {
		return ErrCorruptData
	}
	switch id.Kind() {
	case model.BlobKind:
		bid, err := model.NewBlobID(id)
		if err != nil {
			return ErrInvalidArgument
		}
		if _, err := model.DecodeBlob(ctx, bytes.NewReader(frame), bid, io.Discard, maxBytes); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return ErrCorruptData
		}
		return nil
	case model.ChangesetKind:
		cid, err := model.NewChangesetID(id)
		if err != nil {
			return ErrInvalidArgument
		}
		if _, err := model.DecodeChangeset(ctx, bytes.NewReader(frame), cid, maxBytes); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return ErrCorruptData
		}
		return nil
	default:
		return ErrInvalidArgument
	}
}

func readAllBounded(ctx context.Context, f *os.File, exact uint64) ([]byte, error) {
	if exact > math.MaxInt {
		return nil, ErrResourceExhausted
	}
	buf := make([]byte, int(exact)+1)
	total := 0
	for total < len(buf) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		n, err := f.Read(buf[total:])
		total += n
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if n == 0 {
			return nil, io.ErrNoProgress
		}
	}
	if uint64(total) != exact {
		return nil, ErrCorruptData
	}
	return buf[:total], nil
}

func cacheDiskError(err error) error {
	if err == nil {
		return nil
	}
	var p *os.PathError
	if errors.As(err, &p) {
		err = p.Err
	}
	if errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT) {
		return errors.Join(ErrResourceExhausted, err)
	}
	return errors.Join(ErrUnavailable, err)
}

func cacheSecureMode(info os.FileInfo, mode os.FileMode, dir bool) bool {
	if info == nil {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Geteuid()) && info.Mode() == mode && info.IsDir() == dir
}

func cacheOpenAt(r *os.Root, name string, flags int, mode os.FileMode) (*os.File, error) {
	return r.OpenFile(name, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, mode)
}

func randomTempName() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]) + ".tmp", nil
}

func isTempName(name string) bool {
	if len(name) != 36 || !strings.HasSuffix(name, ".tmp") {
		return false
	}
	b, err := hex.DecodeString(name[:32])
	return err == nil && hex.EncodeToString(b) == name[:32]
}

func diskFileName(id model.TypedID, seq uint64) string {
	raw, _ := id.MarshalBinary()
	var s [8]byte
	binary.BigEndian.PutUint64(s[:], seq)
	return fmt.Sprintf("%s%s-%s", diskFilePrefix, hex.EncodeToString(raw), hex.EncodeToString(s[:]))
}

func parseDiskFileName(name string) (model.TypedID, uint64, bool) {
	if !strings.HasPrefix(name, diskFilePrefix) {
		return model.TypedID{}, 0, false
	}
	rest := name[len(diskFilePrefix):]
	if len(rest) != 70+1+16 || rest[70] != '-' {
		return model.TypedID{}, 0, false
	}
	raw, err := hex.DecodeString(rest[:70])
	if err != nil {
		return model.TypedID{}, 0, false
	}
	id, err := model.ParseTypedID(raw)
	if err != nil {
		return model.TypedID{}, 0, false
	}
	seq, err := strconv.ParseUint(rest[71:], 16, 64)
	if err != nil || seq == 0 {
		return model.TypedID{}, 0, false
	}
	return id, seq, true
}
