//go:build darwin || linux

package metadata

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"

	"canopy.local/canopy/internal/model"
)

const (
	OutboxPartitions            = SpannerOutboxShards // 256
	MaxOutboxMetadataBytes      = 4096
	MaxOutboxCursorBytes        = 512
	MaxOutboxEventsPerPartition = 4096
	MaxOutboxConsumersPerPart   = 256
	MaxOutboxConsumerIDBytes    = SpannerMaxOpaqueBytes // 128
	MaxOutboxConcurrentOps      = 1024
	MaxOutboxRecoveryBatch      = 1024
	MaxOutboxPartitionBytes     = 16 << 20

	OutboxOpPublish        = "outboxPublish"
	OutboxOpList           = "outboxList"
	OutboxOpAck            = "outboxAck"
	OutboxOpReplay         = "outboxReplay"
	OutboxOpCheckpoint     = "outboxCheckpoint"
	OutboxOpReadCheckpoint = "outboxReadCheckpoint"

	outboxMagic       = "COUTBOX\x00V1\x00"
	outboxCursorVer   = byte(1)
	outboxModePending = byte(0)
	outboxModeReplay  = byte(1)
)

// OutboxAuthority is constructor-only trusted composition, never request input.
// Implementations must verify authenticated principal/session, repository,
// operation and current policy before lookup or mutation, and bound work.
type OutboxAuthority interface {
	Authorize(context.Context, Scope, string) error
}

// OutboxOptions bounds per-partition capacity, metadata sizes, concurrency, and
// startup temp recovery. Zero values fail closed with ErrInvalidArgument.
type OutboxOptions struct {
	MaxEventsPerPartition    int
	MaxConsumersPerPartition int
	MaxMetadataBytes         int
	MaxPartitionBytes        uint64
	MaxConcurrentOps         int
	RecoveryBatch            int
}

func (o OutboxOptions) validate() error {
	if o.MaxEventsPerPartition < 1 || o.MaxEventsPerPartition > MaxOutboxEventsPerPartition ||
		o.MaxConsumersPerPartition < 1 || o.MaxConsumersPerPartition > MaxOutboxConsumersPerPart ||
		o.MaxMetadataBytes < 1 || o.MaxMetadataBytes > MaxOutboxMetadataBytes ||
		o.MaxPartitionBytes < 1024 || o.MaxPartitionBytes > MaxOutboxPartitionBytes ||
		o.MaxConcurrentOps < 1 || o.MaxConcurrentOps > MaxOutboxConcurrentOps ||
		o.RecoveryBatch < 1 || o.RecoveryBatch > MaxOutboxRecoveryBatch {
		return ErrInvalidArgument
	}
	return nil
}

// OutboxEventInput represents one publication event and its opaque metadata to
// persist atomically in its deterministic partition.
type OutboxEventInput struct {
	Publication Publication
	Metadata    []byte
}

// OutboxRecord is an owned persisted outbox item with its partition, metadata,
// and acknowledgment state. Returned records never alias store state.
type OutboxRecord struct {
	Partition    uint8
	Item         OutboxItem
	Metadata     []byte
	Acknowledged bool
}

// CheckpointEntry records one processed sibling event for a consumer inside a
// partition, supporting safe deduplication of duplicate and out-of-order events.
type CheckpointEntry struct {
	Event         EventID
	Changeset     model.ChangesetID
	PublicationID PublicationID
	PortAcked     bool
	Metadata      []byte
}

// ConsumerCheckpoint is the owned durable checkpoint state for one
// (ConsumerID, Repository, Partition).
type ConsumerCheckpoint struct {
	ConsumerID string
	Repository [16]byte
	Partition  uint8
	Cursor     string
	Metadata   []byte
	Entries    []CheckpointEntry
}

// CheckpointUpdate atomically commits a consumer's checkpoint metadata, cursor,
// and processed event receipts within one partition. When AckEvents is true,
// matching outbox events in the same partition are marked acknowledged in the
// same atomic commit.
type CheckpointUpdate struct {
	ConsumerID string
	Partition  uint8
	Cursor     string
	Metadata   []byte
	Processed  []CheckpointEntry
	AckEvents  bool
}

// OutboxHandler processes one outbox delivery and optionally returns bounded
// checkpoint entry metadata to persist atomically with the consumer receipt.
type OutboxHandler func(ctx context.Context, item OutboxItem) (entryMeta []byte, err error)

// ConsumeResult summarizes one bounded consumption batch against metadata.Port.
type ConsumeResult struct {
	Listed       int
	Processed    int
	Deduplicated int
	Acked        int
	NextCursor   string
}

type outboxDiskOps struct {
	before func(string) error
	write  func(*os.File, []byte) (int, error)
}

// DurableOutbox persists replayable 256-partitioned publication events
// atomically with event metadata and consumer checkpoints under an os.Root.
// Distinct partitions progress concurrently with per-partition locks and no
// repository-wide mutex or global ingestion sequencer.
type DurableOutbox struct {
	mu                     sync.Mutex
	partMu                 [OutboxPartitions]sync.Mutex
	root, staging, parts   *os.Root
	dir, stage, partDir    *os.File
	path                   string
	opts                   OutboxOptions
	auth                   OutboxAuthority
	ops                    outboxDiskOps
	active                 int
	recoveryErr            error
	ready, closing, closed bool
}

// OutboxPartition computes the deterministic 256-way shard for (repo, event),
// matching SpannerOutboxKey / SpannerOutboxShard.
func OutboxPartition(repo [16]byte, event EventID) (uint8, error) {
	_, shard, err := outboxRoute(repo, event)
	return shard, err
}

func outboxRoute(repo [16]byte, event EventID) ([32]byte, uint8, error) {
	if len(event) == 0 || len(event) > MaxPublicationEventBytes {
		return [32]byte{}, 0, ErrInvalidArgument
	}
	key, err := SpannerOutboxKey(repo, event)
	if err != nil {
		return [32]byte{}, 0, err
	}
	return key.Route, uint8(SpannerOutboxShard(key)), nil
}

// ValidateOutboxItem checks typed identity bounds and event equality without
// asserting storage durability or authorization.
func ValidateOutboxItem(item OutboxItem) error {
	if len(item.ID) == 0 || len(item.ID) > MaxPublicationEventBytes ||
		item.ID != item.Publication.Event ||
		len(item.Publication.ID) == 0 || len(item.Publication.ID) > SpannerMaxOpaqueBytes ||
		item.Publication.Changeset.Validate() != nil {
		return ErrInvalidArgument
	}
	return nil
}

// OpenDurableOutbox opens an existing private 0700 directory for durable outbox
// and checkpoint persistence. RecoverTemps must succeed before operations run.
func OpenDurableOutbox(path string, opts OutboxOptions, auth OutboxAuthority) (*DurableOutbox, error) {
	return openDurableOutbox(path, opts, auth, outboxDiskOps{})
}

func openDurableOutbox(path string, opts OutboxOptions, auth OutboxAuthority, ops outboxDiskOps) (_ *DurableOutbox, err error) {
	if nilDependency(auth) {
		return nil, ErrFailedPrecondition
	}
	if path == "" || opts.validate() != nil {
		return nil, ErrInvalidArgument
	}
	path, err = filepath.Abs(filepath.Clean(path))
	if err != nil {
		return nil, ErrInvalidArgument
	}
	s := &DurableOutbox{path: path, opts: opts, auth: auth, ops: ops}
	defer func() {
		if err != nil {
			for _, closer := range []io.Closer{s.stage, s.staging, s.partDir, s.parts, s.dir, s.root} {
				if !nilDependency(closer) {
					_ = closer.Close()
				}
			}
		}
	}()
	s.dir, err = os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if err != nil {
		return nil, outboxStorageError(err)
	}
	if err = syscall.Flock(int(s.dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, errors.Join(ErrUnavailable, err)
	}
	s.root, err = os.OpenRoot(path)
	if err != nil {
		return nil, outboxStorageError(err)
	}
	if err = s.root.Mkdir(".staging", 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, outboxStorageError(err)
	}
	s.stage, err = outboxOpenAt(s.root, ".staging", os.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		return nil, outboxStorageError(err)
	}
	s.staging, err = s.root.OpenRoot(".staging")
	if err != nil {
		return nil, outboxStorageError(err)
	}
	if err = s.root.Mkdir("partitions", 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, outboxStorageError(err)
	}
	s.partDir, err = outboxOpenAt(s.root, "partitions", os.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		return nil, outboxStorageError(err)
	}
	s.parts, err = s.root.OpenRoot("partitions")
	if err != nil {
		return nil, outboxStorageError(err)
	}
	if err = s.checkDirs(); err != nil {
		return nil, err
	}
	if err = s.dir.Sync(); err != nil {
		return nil, outboxStorageError(err)
	}
	return s, nil
}

func outboxOpenAt(root *os.Root, name string, flags int, mode os.FileMode) (*os.File, error) {
	return root.OpenFile(name, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, mode)
}

func outboxSecure(info os.FileInfo, mode os.FileMode) bool {
	if info == nil {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Geteuid()) && info.Mode() == mode
}

func outboxStorageError(err error) error {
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

func (s *DurableOutbox) step(point string, fn func() error) error {
	if s.ops.before != nil {
		if err := s.ops.before(point); err != nil {
			return outboxStorageError(err)
		}
	}
	return outboxStorageError(fn())
}

func (s *DurableOutbox) checkDirs() error {
	a, e1 := s.dir.Stat()
	b, e2 := os.Lstat(s.path)
	c, e3 := s.root.Lstat(".")
	d, e4 := s.stage.Stat()
	e, e5 := s.root.Lstat(".staging")
	f, e6 := s.staging.Lstat(".")
	g, e7 := s.partDir.Stat()
	h, e8 := s.root.Lstat("partitions")
	k, e9 := s.parts.Lstat(".")
	if err := errors.Join(e1, e2, e3, e4, e5, e6, e7, e8, e9); err != nil {
		return outboxStorageError(err)
	}
	if !outboxSecure(a, os.ModeDir|0700) || !outboxSecure(b, os.ModeDir|0700) || !outboxSecure(c, os.ModeDir|0700) ||
		!outboxSecure(d, os.ModeDir|0700) || !outboxSecure(e, os.ModeDir|0700) || !outboxSecure(f, os.ModeDir|0700) ||
		!outboxSecure(g, os.ModeDir|0700) || !outboxSecure(h, os.ModeDir|0700) || !outboxSecure(k, os.ModeDir|0700) ||
		!os.SameFile(a, b) || !os.SameFile(a, c) || !os.SameFile(d, e) || !os.SameFile(d, f) || !os.SameFile(g, h) || !os.SameFile(g, k) {
		return ErrUnavailable
	}
	devA := a.Sys().(*syscall.Stat_t).Dev
	devD := d.Sys().(*syscall.Stat_t).Dev
	devG := g.Sys().(*syscall.Stat_t).Dev
	if devA != devD || devA != devG {
		return ErrUnavailable
	}
	return nil
}

func outboxTempName(name string) bool {
	if len(name) != 36 || !strings.HasSuffix(name, ".tmp") {
		return false
	}
	b, err := hex.DecodeString(name[:32])
	return err == nil && hex.EncodeToString(b) == name[:32]
}

// RecoverTemps removes orphan staging files in bounded batches before opening
// the store for normal operations.
func (s *DurableOutbox) RecoverTemps(ctx context.Context) (done bool, err error) {
	if s == nil || ctx == nil {
		return false, ErrInvalidArgument
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.root == nil {
		return false, ErrInvalidArgument
	}
	if s.recoveryErr != nil {
		return false, s.recoveryErr
	}
	defer func() {
		if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			s.recoveryErr = err
		}
	}()
	if s.closing {
		return false, ErrUnavailable
	}
	if s.ready || s.active != 0 {
		return false, ErrFailedPrecondition
	}
	if err = ctx.Err(); err != nil {
		return false, err
	}
	if err = s.checkDirs(); err != nil {
		return false, err
	}
	if _, err = s.stage.Seek(0, io.SeekStart); err != nil {
		return false, outboxStorageError(err)
	}
	entries, err := s.stage.ReadDir(s.opts.RecoveryBatch)
	if err != nil && err != io.EOF {
		return false, outboxStorageError(err)
	}
	for _, entry := range entries {
		if e := ctx.Err(); e != nil {
			return false, e
		}
		info, e := s.staging.Lstat(entry.Name())
		if e != nil {
			return false, outboxStorageError(e)
		}
		if !outboxTempName(entry.Name()) || (!outboxSecure(info, 0600) && !outboxSecure(info, 0400)) {
			return false, ErrCorruptData
		}
		if e = s.staging.Remove(entry.Name()); e != nil {
			return false, outboxStorageError(e)
		}
	}
	if e := s.stage.Sync(); e != nil {
		return false, outboxStorageError(e)
	}
	if e := ctx.Err(); e != nil {
		return false, e
	}
	s.ready = err == io.EOF
	return s.ready, nil
}

// Close stops new admissions immediately. If operations are in flight, it
// returns ErrFailedPrecondition until they drain.
func (s *DurableOutbox) Close() error {
	if s == nil {
		return ErrInvalidArgument
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.root == nil {
		return ErrInvalidArgument
	}
	if s.closed {
		return nil
	}
	s.closing = true
	if s.active != 0 {
		return ErrFailedPrecondition
	}
	s.closed = true
	return outboxStorageError(errors.Join(s.stage.Close(), s.staging.Close(), s.partDir.Close(), s.parts.Close(), s.dir.Close(), s.root.Close()))
}

func (s *DurableOutbox) acquire(ctx context.Context) error {
	if s == nil || ctx == nil {
		return ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.root == nil {
		return ErrInvalidArgument
	}
	if s.closing || s.closed {
		return ErrUnavailable
	}
	if !s.ready {
		return ErrFailedPrecondition
	}
	if s.active >= s.opts.MaxConcurrentOps {
		return ErrResourceExhausted
	}
	s.active++
	return nil
}

func (s *DurableOutbox) release() {
	s.mu.Lock()
	s.active--
	s.mu.Unlock()
}

func (s *DurableOutbox) authorize(ctx context.Context, scope Scope, op string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	err := s.auth.Authorize(ctx, scope, op)
	if cancel := ctx.Err(); cancel != nil {
		return cancel
	}
	if err == nil {
		return nil
	}
	for _, sentinel := range []error{
		ErrUnauthenticated, ErrPermissionDenied, ErrInvalidArgument,
		ErrFailedPrecondition, ErrResourceExhausted, ErrUnavailable, ErrDeadlineExceeded,
	} {
		if errors.Is(err, sentinel) {
			return sentinel
		}
	}
	return ErrPermissionDenied
}

func outboxPartitionFile(shard uint8, repo [16]byte) string {
	return fmt.Sprintf("%02x-%x.obx", shard, repo[:])
}

type storedEvent struct {
	route        [32]byte
	event        EventID
	changeset    model.ChangesetID
	pubID        PublicationID
	metadata     []byte
	acknowledged bool
}

type storedCheckpointEntry struct {
	event     EventID
	changeset model.ChangesetID
	pubID     PublicationID
	portAcked bool
	metadata  []byte
}

type storedCheckpoint struct {
	consumerID string
	cursor     string
	metadata   []byte
	entries    []storedCheckpointEntry
}

type partitionState struct {
	shard       uint8
	repo        [16]byte
	events      []storedEvent
	checkpoints []storedCheckpoint
}

func compareStoredEvent(a, b storedEvent) int {
	if c := bytes.Compare(a.route[:], b.route[:]); c != 0 {
		return c
	}
	return cmp.Compare(a.event, b.event)
}

func decodePartitionState(data []byte, repo [16]byte, shard uint8, opts OutboxOptions) (*partitionState, error) {
	// Magic(11) + ver(2) + shard(1) + repo(16) + eventCount(4) + cpCount(4) + sha256(32)
	const headerLen = len(outboxMagic) + 2 + 1 + 16 + 4 + 4
	if len(data) < headerLen+32 || uint64(len(data)) > opts.MaxPartitionBytes {
		return nil, ErrCorruptData
	}
	payloadEnd := len(data) - 32
	sum := sha256.Sum256(data[:payloadEnd])
	if !bytes.Equal(sum[:], data[payloadEnd:]) {
		return nil, ErrCorruptData
	}
	if string(data[:len(outboxMagic)]) != outboxMagic {
		return nil, ErrCorruptData
	}
	off := len(outboxMagic)
	ver := binary.BigEndian.Uint16(data[off : off+2])
	off += 2
	if ver != 1 || data[off] != shard {
		return nil, ErrCorruptData
	}
	off++
	if !bytes.Equal(data[off:off+16], repo[:]) {
		return nil, ErrCorruptData
	}
	off += 16
	evCount := binary.BigEndian.Uint32(data[off : off+4])
	off += 4
	cpCount := binary.BigEndian.Uint32(data[off : off+4])
	off += 4
	if int(evCount) > opts.MaxEventsPerPartition || int(cpCount) > opts.MaxConsumersPerPartition {
		return nil, ErrCorruptData
	}

	b := data[off:payloadEnd]
	readBytes16 := func(max int) ([]byte, error) {
		if len(b) < 2 {
			return nil, ErrCorruptData
		}
		n := int(binary.BigEndian.Uint16(b[:2]))
		b = b[2:]
		if n > max || len(b) < n {
			return nil, ErrCorruptData
		}
		out := append([]byte(nil), b[:n]...)
		b = b[n:]
		return out, nil
	}
	readBytes32 := func(max int) ([]byte, error) {
		if len(b) < 4 {
			return nil, ErrCorruptData
		}
		n := int(binary.BigEndian.Uint32(b[:4]))
		b = b[4:]
		if n < 0 || n > max || len(b) < n {
			return nil, ErrCorruptData
		}
		out := append([]byte(nil), b[:n]...)
		b = b[n:]
		return out, nil
	}
	readChangeset := func() (model.ChangesetID, error) {
		if len(b) < model.TypedIDSize {
			return model.ChangesetID{}, ErrCorruptData
		}
		cs, err := model.ParseChangesetID(b[:model.TypedIDSize])
		b = b[model.TypedIDSize:]
		if err != nil {
			return model.ChangesetID{}, ErrCorruptData
		}
		return cs, nil
	}
	readBool := func() (bool, error) {
		if len(b) < 1 {
			return false, ErrCorruptData
		}
		v := b[0]
		b = b[1:]
		if v != 0 && v != 1 {
			return false, ErrCorruptData
		}
		return v == 1, nil
	}

	st := &partitionState{
		shard:       shard,
		repo:        repo,
		events:      make([]storedEvent, 0, evCount),
		checkpoints: make([]storedCheckpoint, 0, cpCount),
	}
	eventsByID := make(map[EventID]storedEvent, evCount)
	pubIDs := make(map[PublicationID]struct{}, evCount)
	for i := uint32(0); i < evCount; i++ {
		if len(b) < 32 {
			return nil, ErrCorruptData
		}
		var ev storedEvent
		copy(ev.route[:], b[:32])
		b = b[32:]
		rawEv, err := readBytes16(MaxPublicationEventBytes)
		if err != nil || len(rawEv) == 0 {
			return nil, ErrCorruptData
		}
		ev.event = EventID(rawEv)
		expectedRoute, expectedShard, err := outboxRoute(repo, ev.event)
		if err != nil || expectedShard != shard || ev.route != expectedRoute {
			return nil, ErrCorruptData
		}
		if ev.changeset, err = readChangeset(); err != nil {
			return nil, err
		}
		rawPub, err := readBytes16(SpannerMaxOpaqueBytes)
		if err != nil || len(rawPub) == 0 {
			return nil, ErrCorruptData
		}
		ev.pubID = PublicationID(rawPub)
		if _, dupPub := pubIDs[ev.pubID]; dupPub {
			return nil, ErrCorruptData
		}
		pubIDs[ev.pubID] = struct{}{}
		if ev.metadata, err = readBytes32(opts.MaxMetadataBytes); err != nil {
			return nil, err
		}
		if ev.acknowledged, err = readBool(); err != nil {
			return nil, err
		}
		if i > 0 && compareStoredEvent(st.events[i-1], ev) >= 0 {
			return nil, ErrCorruptData
		}
		eventsByID[ev.event] = ev
		st.events = append(st.events, ev)
	}

	for i := uint32(0); i < cpCount; i++ {
		rawCID, err := readBytes16(MaxOutboxConsumerIDBytes)
		if err != nil || len(rawCID) == 0 {
			return nil, ErrCorruptData
		}
		rawCur, err := readBytes16(MaxOutboxCursorBytes)
		if err != nil {
			return nil, err
		}
		meta, err := readBytes32(opts.MaxMetadataBytes)
		if err != nil {
			return nil, err
		}
		if len(b) < 4 {
			return nil, ErrCorruptData
		}
		entryCount := binary.BigEndian.Uint32(b[:4])
		b = b[4:]
		if int(entryCount) > opts.MaxEventsPerPartition {
			return nil, ErrCorruptData
		}
		cp := storedCheckpoint{
			consumerID: string(rawCID),
			cursor:     string(rawCur),
			metadata:   meta,
			entries:    make([]storedCheckpointEntry, 0, entryCount),
		}
		if i > 0 && cmp.Compare(st.checkpoints[i-1].consumerID, cp.consumerID) >= 0 {
			return nil, ErrCorruptData
		}
		for j := uint32(0); j < entryCount; j++ {
			rawEv, err := readBytes16(MaxPublicationEventBytes)
			if err != nil || len(rawEv) == 0 {
				return nil, ErrCorruptData
			}
			_, entryShard, err := outboxRoute(repo, EventID(rawEv))
			if err != nil || entryShard != shard {
				return nil, ErrCorruptData
			}
			cs, err := readChangeset()
			if err != nil {
				return nil, err
			}
			rawPub, err := readBytes16(SpannerMaxOpaqueBytes)
			if err != nil || len(rawPub) == 0 {
				return nil, ErrCorruptData
			}
			portAcked, err := readBool()
			if err != nil {
				return nil, err
			}
			emeta, err := readBytes32(opts.MaxMetadataBytes)
			if err != nil {
				return nil, err
			}
			entry := storedCheckpointEntry{
				event:     EventID(rawEv),
				changeset: cs,
				pubID:     PublicationID(rawPub),
				portAcked: portAcked,
				metadata:  emeta,
			}
			if ev, exists := eventsByID[entry.event]; exists && (ev.changeset != entry.changeset || ev.pubID != entry.pubID) {
				return nil, ErrCorruptData
			}
			if j > 0 && cmp.Compare(cp.entries[j-1].event, entry.event) >= 0 {
				return nil, ErrCorruptData
			}
			cp.entries = append(cp.entries, entry)
		}
		st.checkpoints = append(st.checkpoints, cp)
	}
	if len(b) != 0 {
		return nil, ErrCorruptData
	}
	return st, nil
}

func encodePartitionState(st *partitionState, opts OutboxOptions) ([]byte, error) {
	if len(st.events) > opts.MaxEventsPerPartition || len(st.checkpoints) > opts.MaxConsumersPerPartition {
		return nil, ErrResourceExhausted
	}
	total := uint64(len(outboxMagic) + 2 + 1 + 16 + 4 + 4 + 32)
	add := func(n int) error {
		if n < 0 || uint64(n) > opts.MaxPartitionBytes-total {
			return ErrResourceExhausted
		}
		total += uint64(n)
		return nil
	}
	for _, ev := range st.events {
		if len(ev.metadata) > opts.MaxMetadataBytes {
			return nil, ErrResourceExhausted
		}
		if err := add(32 + 2 + len(ev.event) + model.TypedIDSize + 2 + len(ev.pubID) + 4 + len(ev.metadata) + 1); err != nil {
			return nil, err
		}
	}
	for _, cp := range st.checkpoints {
		if len(cp.entries) > opts.MaxEventsPerPartition || len(cp.metadata) > opts.MaxMetadataBytes || len(cp.cursor) > MaxOutboxCursorBytes {
			return nil, ErrResourceExhausted
		}
		if err := add(2 + len(cp.consumerID) + 2 + len(cp.cursor) + 4 + len(cp.metadata) + 4); err != nil {
			return nil, err
		}
		for _, e := range cp.entries {
			if len(e.metadata) > opts.MaxMetadataBytes {
				return nil, ErrResourceExhausted
			}
			if err := add(2 + len(e.event) + model.TypedIDSize + 2 + len(e.pubID) + 1 + 4 + len(e.metadata)); err != nil {
				return nil, err
			}
		}
	}

	buf := make([]byte, 0, total)
	buf = append(buf, outboxMagic...)
	buf = binary.BigEndian.AppendUint16(buf, 1)
	buf = append(buf, st.shard)
	buf = append(buf, st.repo[:]...)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(st.events)))
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(st.checkpoints)))

	appendB16 := func(s string) {
		buf = binary.BigEndian.AppendUint16(buf, uint16(len(s)))
		buf = append(buf, s...)
	}
	appendB32 := func(p []byte) {
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(p)))
		buf = append(buf, p...)
	}
	for _, ev := range st.events {
		buf = append(buf, ev.route[:]...)
		appendB16(string(ev.event))
		rawCS, err := ev.changeset.TypedID().MarshalBinary()
		if err != nil {
			return nil, ErrInvalidArgument
		}
		buf = append(buf, rawCS...)
		appendB16(string(ev.pubID))
		appendB32(ev.metadata)
		if ev.acknowledged {
			buf = append(buf, 1)
		} else {
			buf = append(buf, 0)
		}
	}
	for _, cp := range st.checkpoints {
		appendB16(cp.consumerID)
		appendB16(cp.cursor)
		appendB32(cp.metadata)
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(cp.entries)))
		for _, e := range cp.entries {
			appendB16(string(e.event))
			rawCS, err := e.changeset.TypedID().MarshalBinary()
			if err != nil {
				return nil, ErrInvalidArgument
			}
			buf = append(buf, rawCS...)
			appendB16(string(e.pubID))
			if e.portAcked {
				buf = append(buf, 1)
			} else {
				buf = append(buf, 0)
			}
			appendB32(e.metadata)
		}
	}
	sum := sha256.Sum256(buf)
	buf = append(buf, sum[:]...)
	return buf, nil
}

func (s *DurableOutbox) readPartitionLocked(repo [16]byte, shard uint8) (*partitionState, bool, error) {
	if err := s.checkDirs(); err != nil {
		return nil, false, err
	}
	name := outboxPartitionFile(shard, repo)
	before, err := s.parts.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return &partitionState{shard: shard, repo: repo}, false, nil
	}
	if err != nil {
		return nil, false, outboxStorageError(err)
	}
	if !outboxSecure(before, 0600) {
		return nil, false, ErrCorruptData
	}
	f, err := outboxOpenAt(s.parts, name, os.O_RDONLY, 0)
	if err != nil {
		return nil, false, outboxStorageError(err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !outboxSecure(info, 0600) || !os.SameFile(before, info) {
		return nil, false, errors.Join(ErrCorruptData, outboxStorageError(err))
	}
	if info.Size() < 0 || uint64(info.Size()) > s.opts.MaxPartitionBytes {
		return nil, false, ErrCorruptData
	}
	data := make([]byte, info.Size())
	if _, err = io.ReadFull(f, data); err != nil {
		return nil, false, ErrCorruptData
	}
	var extra [1]byte
	if n, e := f.Read(extra[:]); n != 0 || e != io.EOF {
		return nil, false, ErrCorruptData
	}
	st, err := decodePartitionState(data, repo, shard, s.opts)
	if err != nil {
		return nil, false, err
	}
	return st, true, nil
}

func (s *DurableOutbox) writePartitionLocked(ctx context.Context, st *partitionState) (err error) {
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = s.checkDirs(); err != nil {
		return err
	}
	payload, err := encodePartitionState(st, s.opts)
	if err != nil {
		return err
	}

	var f *os.File
	var tmpName string
	for i := 0; i < 16; i++ {
		var random [16]byte
		if _, err = rand.Read(random[:]); err != nil {
			return outboxStorageError(err)
		}
		tmpName = hex.EncodeToString(random[:]) + ".tmp"
		f, err = outboxOpenAt(s.staging, tmpName, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		if !errors.Is(err, os.ErrExist) {
			break
		}
	}
	if err != nil {
		return outboxStorageError(err)
	}

	present, uncertain, committed := true, false, false
	defer func() {
		if f != nil {
			err = errors.Join(err, outboxStorageError(f.Close()))
		}
		if present {
			e := s.step("cleanup", func() error { return s.staging.Remove(tmpName) })
			if e == nil {
				e = s.step("cleanupSync", s.stage.Sync)
			}
			err = errors.Join(err, e)
		}
		if err != nil && uncertain && !committed {
			err = errors.Join(ErrOutcomeUnknown, err)
		}
	}()

	info, err := f.Stat()
	if err != nil || !outboxSecure(info, 0600) {
		return errors.Join(ErrUnavailable, outboxStorageError(err))
	}
	if err = s.step("write", func() error {
		for off := 0; off < len(payload); {
			if e := ctx.Err(); e != nil {
				return e
			}
			var n int
			var e error
			if s.ops.write != nil {
				n, e = s.ops.write(f, payload[off:])
			} else {
				n, e = f.Write(payload[off:])
			}
			if n < 0 || n > len(payload)-off {
				return io.ErrShortWrite
			}
			off += n
			if e != nil {
				return e
			}
			if n == 0 {
				return io.ErrShortWrite
			}
		}
		return nil
	}); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	if err = s.step("fileSync", f.Sync); err != nil {
		return err
	}
	info, err = f.Stat()
	if err != nil {
		return outboxStorageError(err)
	}
	closeErr := f.Close()
	f = nil
	if err = errors.Join(outboxStorageError(closeErr), s.step("close", func() error { return nil })); err != nil {
		return err
	}
	if err = s.step("beforeRename", func() error { return ctx.Err() }); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	if err = s.checkDirs(); err != nil {
		return err
	}
	current, e := s.staging.Lstat(tmpName)
	if e != nil || !outboxSecure(current, 0600) || !os.SameFile(info, current) {
		return errors.Join(ErrUnavailable, outboxStorageError(e))
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	target := "partitions/" + outboxPartitionFile(st.shard, st.repo)
	uncertain = true
	if err = s.step("rename", func() error { return s.root.Rename(".staging/"+tmpName, target) }); err != nil {
		return err
	}
	present = false
	if err = s.step("afterRename", func() error { return ctx.Err() }); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	if err = s.step("dirSync", s.partDir.Sync); err != nil {
		return err
	}
	if err = s.step("stagingSync", s.stage.Sync); err != nil {
		return err
	}
	committed = true
	return nil
}

func validateEventInput(scope Scope, in OutboxEventInput, maxMeta int) (storedEvent, uint8, error) {
	item := OutboxItem{ID: in.Publication.Event, Publication: in.Publication}
	if ValidateOutboxItem(item) != nil || in.Publication.Repository != scope.Repository {
		return storedEvent{}, 0, ErrInvalidArgument
	}
	if len(in.Metadata) > maxMeta {
		return storedEvent{}, 0, ErrResourceExhausted
	}
	route, shard, err := outboxRoute(scope.Repository, in.Publication.Event)
	if err != nil {
		return storedEvent{}, 0, err
	}
	return storedEvent{
		route:     route,
		event:     EventID(strings.Clone(string(in.Publication.Event))),
		changeset: in.Publication.Changeset,
		pubID:     PublicationID(strings.Clone(string(in.Publication.ID))),
		metadata:  bytes.Clone(in.Metadata),
	}, shard, nil
}

func applyEventLocked(st *partitionState, incoming storedEvent, maxEvents int, preserveExistingMeta bool) (int, error) {
	idx, found := slices.BinarySearchFunc(st.events, incoming, compareStoredEvent)
	if found {
		cur := st.events[idx]
		if cur.changeset != incoming.changeset || cur.pubID != incoming.pubID {
			return -1, ErrConflict
		}
		if !preserveExistingMeta && !bytes.Equal(cur.metadata, incoming.metadata) {
			return -1, ErrConflict
		}
		// Duplicate persistence is idempotent and never erases Acknowledged.
		return idx, nil
	}
	for _, ev := range st.events {
		if ev.pubID == incoming.pubID {
			return -1, ErrConflict
		}
	}
	if len(st.events) >= maxEvents {
		return -1, ErrResourceExhausted
	}
	st.events = slices.Insert(st.events, idx, incoming)
	return idx, nil
}

func findEventByID(st *partitionState, route [32]byte, event EventID) (int, bool) {
	probe := storedEvent{route: route, event: event}
	return slices.BinarySearchFunc(st.events, probe, compareStoredEvent)
}

func applyCheckpointLocked(st *partitionState, scope Scope, update CheckpointUpdate, opts OutboxOptions) (int, error) {
	if update.ConsumerID == "" || len(update.ConsumerID) > MaxOutboxConsumerIDBytes || len(update.Cursor) > MaxOutboxCursorBytes {
		return -1, ErrInvalidArgument
	}
	if len(update.Metadata) > opts.MaxMetadataBytes {
		return -1, ErrResourceExhausted
	}
	// Validate and deduplicate incoming entries before mutating state.
	dedup := make([]storedCheckpointEntry, 0, len(update.Processed))
	byEvent := make(map[EventID]int, len(update.Processed))
	for _, entry := range update.Processed {
		if len(entry.Event) == 0 || len(entry.Event) > MaxPublicationEventBytes ||
			entry.Changeset.Validate() != nil ||
			len(entry.PublicationID) == 0 || len(entry.PublicationID) > SpannerMaxOpaqueBytes {
			return -1, ErrInvalidArgument
		}
		if len(entry.Metadata) > opts.MaxMetadataBytes {
			return -1, ErrResourceExhausted
		}
		route, shard, err := outboxRoute(scope.Repository, entry.Event)
		if err != nil {
			return -1, err
		}
		if shard != update.Partition {
			return -1, ErrInvalidArgument
		}
		evIdx, found := findEventByID(st, route, entry.Event)
		if found {
			ev := st.events[evIdx]
			if ev.changeset != entry.Changeset || ev.pubID != entry.PublicationID {
				return -1, ErrConflict
			}
		} else if update.AckEvents {
			return -1, ErrNotFound
		}
		cloned := storedCheckpointEntry{
			event:     EventID(strings.Clone(string(entry.Event))),
			changeset: entry.Changeset,
			pubID:     PublicationID(strings.Clone(string(entry.PublicationID))),
			portAcked: entry.PortAcked,
			metadata:  bytes.Clone(entry.Metadata),
		}
		if prevIdx, exists := byEvent[cloned.event]; exists {
			prev := &dedup[prevIdx]
			if prev.changeset != cloned.changeset || prev.pubID != cloned.pubID {
				return -1, ErrConflict
			}
			prev.portAcked = prev.portAcked || cloned.portAcked
			if cloned.metadata != nil {
				prev.metadata = cloned.metadata
			}
			continue
		}
		byEvent[cloned.event] = len(dedup)
		dedup = append(dedup, cloned)
	}

	cpIdx, found := slices.BinarySearchFunc(st.checkpoints, storedCheckpoint{consumerID: update.ConsumerID}, func(a, b storedCheckpoint) int {
		return cmp.Compare(a.consumerID, b.consumerID)
	})
	var cp storedCheckpoint
	if found {
		cp = st.checkpoints[cpIdx]
		cp.entries = slices.Clone(cp.entries)
		cp.metadata = bytes.Clone(cp.metadata)
	} else {
		if len(st.checkpoints) >= opts.MaxConsumersPerPartition {
			return -1, ErrResourceExhausted
		}
		cp = storedCheckpoint{consumerID: strings.Clone(update.ConsumerID)}
	}
	if update.Cursor != "" {
		cp.cursor = strings.Clone(update.Cursor)
	}
	if update.Metadata != nil {
		cp.metadata = bytes.Clone(update.Metadata)
	}

	for _, incoming := range dedup {
		eIdx, eFound := slices.BinarySearchFunc(cp.entries, incoming, func(a, b storedCheckpointEntry) int {
			return cmp.Compare(a.event, b.event)
		})
		if eFound {
			cur := &cp.entries[eIdx]
			if cur.changeset != incoming.changeset || cur.pubID != incoming.pubID {
				return -1, ErrConflict
			}
			cur.portAcked = cur.portAcked || incoming.portAcked
			if incoming.metadata != nil {
				cur.metadata = incoming.metadata
			}
		} else {
			if len(cp.entries) >= opts.MaxEventsPerPartition {
				return -1, ErrResourceExhausted
			}
			cp.entries = slices.Insert(cp.entries, eIdx, incoming)
		}
	}

	if update.AckEvents {
		for _, entry := range dedup {
			route, _, _ := outboxRoute(scope.Repository, entry.event)
			evIdx, _ := findEventByID(st, route, entry.event)
			st.events[evIdx].acknowledged = true
		}
	}

	if found {
		st.checkpoints[cpIdx] = cp
	} else {
		st.checkpoints = slices.Insert(st.checkpoints, cpIdx, cp)
	}
	return cpIdx, nil
}

func cloneRecord(repo [16]byte, shard uint8, ev storedEvent) OutboxRecord {
	pub := Publication{
		Repository: repo,
		Changeset:  ev.changeset,
		ID:         PublicationID(strings.Clone(string(ev.pubID))),
		Event:      EventID(strings.Clone(string(ev.event))),
	}
	return OutboxRecord{
		Partition:    shard,
		Item:         OutboxItem{ID: pub.Event, Publication: pub},
		Metadata:     bytes.Clone(ev.metadata),
		Acknowledged: ev.acknowledged,
	}
}

func cloneCheckpoint(repo [16]byte, shard uint8, cp storedCheckpoint) ConsumerCheckpoint {
	out := ConsumerCheckpoint{
		ConsumerID: strings.Clone(cp.consumerID),
		Repository: repo,
		Partition:  shard,
		Cursor:     strings.Clone(cp.cursor),
		Metadata:   bytes.Clone(cp.metadata),
		Entries:    make([]CheckpointEntry, len(cp.entries)),
	}
	for i, e := range cp.entries {
		out.Entries[i] = CheckpointEntry{
			Event:         EventID(strings.Clone(string(e.event))),
			Changeset:     e.changeset,
			PublicationID: PublicationID(strings.Clone(string(e.pubID))),
			PortAcked:     e.portAcked,
			Metadata:      bytes.Clone(e.metadata),
		}
	}
	return out
}

// PersistEvent atomically persists one publication event and its metadata in
// its deterministic partition. Exact duplicates are idempotent and preserve any
// existing acknowledgment; conflicting bindings fail with ErrConflict.
func (s *DurableOutbox) PersistEvent(ctx context.Context, scope Scope, input OutboxEventInput) (OutboxRecord, error) {
	if err := s.acquire(ctx); err != nil {
		return OutboxRecord{}, err
	}
	defer s.release()
	if err := s.authorize(ctx, scope, OutboxOpPublish); err != nil {
		return OutboxRecord{}, err
	}
	incoming, shard, err := validateEventInput(scope, input, s.opts.MaxMetadataBytes)
	if err != nil {
		return OutboxRecord{}, err
	}
	s.partMu[shard].Lock()
	defer s.partMu[shard].Unlock()

	st, _, err := s.readPartitionLocked(scope.Repository, shard)
	if err != nil {
		return OutboxRecord{}, err
	}
	idx, found := findEventByID(st, incoming.route, incoming.event)
	if found {
		cur := st.events[idx]
		if cur.changeset != incoming.changeset || cur.pubID != incoming.pubID || !bytes.Equal(cur.metadata, incoming.metadata) {
			return OutboxRecord{}, ErrConflict
		}
	} else {
		idx, err = applyEventLocked(st, incoming, s.opts.MaxEventsPerPartition, false)
		if err != nil {
			return OutboxRecord{}, err
		}
		if err = s.writePartitionLocked(ctx, st); err != nil {
			return OutboxRecord{}, err
		}
	}
	return cloneRecord(scope.Repository, shard, st.events[idx]), nil
}

// PersistAndCheckpoint atomically persists a batch of same-partition
// publication events, their metadata, and an optional consumer checkpoint in one
// crash-safe disk commit.
func (s *DurableOutbox) PersistAndCheckpoint(ctx context.Context, scope Scope, events []OutboxEventInput, checkpoint *CheckpointUpdate) error {
	return s.persistAndCheckpointInternal(ctx, scope, events, checkpoint, false)
}

func (s *DurableOutbox) persistAndCheckpointInternal(ctx context.Context, scope Scope, events []OutboxEventInput, checkpoint *CheckpointUpdate, preserveExistingMeta bool) error {
	if len(events) == 0 && checkpoint == nil {
		return ErrInvalidArgument
	}
	if err := s.acquire(ctx); err != nil {
		return err
	}
	defer s.release()
	if len(events) > 0 {
		if err := s.authorize(ctx, scope, OutboxOpPublish); err != nil {
			return err
		}
	}
	if checkpoint != nil {
		if err := s.authorize(ctx, scope, OutboxOpCheckpoint); err != nil {
			return err
		}
		if checkpoint.AckEvents {
			if err := s.authorize(ctx, scope, OutboxOpAck); err != nil {
				return err
			}
		}
	}
	if len(events) > s.opts.MaxEventsPerPartition {
		return ErrResourceExhausted
	}
	var shard uint8
	shardSet := false
	parsed := make([]storedEvent, 0, len(events))
	for _, in := range events {
		ev, evShard, err := validateEventInput(scope, in, s.opts.MaxMetadataBytes)
		if err != nil {
			return err
		}
		if !shardSet {
			shard = evShard
			shardSet = true
		} else if evShard != shard {
			return ErrInvalidArgument
		}
		parsed = append(parsed, ev)
	}
	if checkpoint != nil {
		if shardSet && checkpoint.Partition != shard {
			return ErrInvalidArgument
		}
		shard = checkpoint.Partition
	}

	s.partMu[shard].Lock()
	defer s.partMu[shard].Unlock()

	st, _, err := s.readPartitionLocked(scope.Repository, shard)
	if err != nil {
		return err
	}
	for _, ev := range parsed {
		if _, err = applyEventLocked(st, ev, s.opts.MaxEventsPerPartition, preserveExistingMeta); err != nil {
			return err
		}
	}
	if checkpoint != nil {
		if _, err = applyCheckpointLocked(st, scope, *checkpoint, s.opts); err != nil {
			return err
		}
	}
	return s.writePartitionLocked(ctx, st)
}

// GetRecord returns the persisted record for (scope.Repository, eventID),
// including its metadata and acknowledgment state.
func (s *DurableOutbox) GetRecord(ctx context.Context, scope Scope, eventID EventID) (OutboxRecord, error) {
	if err := s.acquire(ctx); err != nil {
		return OutboxRecord{}, err
	}
	defer s.release()
	if err := s.authorize(ctx, scope, OutboxOpList); err != nil {
		return OutboxRecord{}, err
	}
	route, shard, err := outboxRoute(scope.Repository, eventID)
	if err != nil {
		return OutboxRecord{}, err
	}
	s.partMu[shard].Lock()
	defer s.partMu[shard].Unlock()

	st, exists, err := s.readPartitionLocked(scope.Repository, shard)
	if err != nil {
		return OutboxRecord{}, err
	}
	if !exists {
		return OutboxRecord{}, ErrNotFound
	}
	idx, found := findEventByID(st, route, eventID)
	if !found {
		return OutboxRecord{}, ErrNotFound
	}
	return cloneRecord(scope.Repository, shard, st.events[idx]), nil
}

// AckOutbox idempotently marks (scope.Repository, eventID) acknowledged
// without erasing the permanent (Repository, EventID) -> Publication binding.
func (s *DurableOutbox) AckOutbox(ctx context.Context, scope Scope, eventID EventID) error {
	if err := s.acquire(ctx); err != nil {
		return err
	}
	defer s.release()
	if err := s.authorize(ctx, scope, OutboxOpAck); err != nil {
		return err
	}
	route, shard, err := outboxRoute(scope.Repository, eventID)
	if err != nil {
		return err
	}
	s.partMu[shard].Lock()
	defer s.partMu[shard].Unlock()

	st, exists, err := s.readPartitionLocked(scope.Repository, shard)
	if err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}
	idx, found := findEventByID(st, route, eventID)
	if !found {
		return ErrNotFound
	}
	if st.events[idx].acknowledged {
		return nil
	}
	st.events[idx].acknowledged = true
	return s.writePartitionLocked(ctx, st)
}

type outboxCursor struct {
	repo  [16]byte
	mode  byte
	shard uint8
	route [32]byte
	event EventID
}

func encodePartitionOutboxCursor(c outboxCursor) string {
	raw := make([]byte, 0, 1+16+1+1+32+len(c.event))
	raw = append(raw, outboxCursorVer)
	raw = append(raw, c.repo[:]...)
	raw = append(raw, c.mode, c.shard)
	raw = append(raw, c.route[:]...)
	raw = append(raw, c.event...)
	return "v1:" + hex.EncodeToString(raw)
}

func decodePartitionOutboxCursor(s string, repo [16]byte, mode byte) (outboxCursor, error) {
	var zero outboxCursor
	if len(s) > MaxOutboxCursorBytes || !strings.HasPrefix(s, "v1:") {
		return zero, ErrInvalidArgument
	}
	raw, err := hex.DecodeString(s[3:])
	if err != nil || len(raw) < 1+16+1+1+32+1 {
		return zero, ErrInvalidArgument
	}
	if raw[0] != outboxCursorVer {
		return zero, ErrInvalidArgument
	}
	var c outboxCursor
	copy(c.repo[:], raw[1:17])
	c.mode = raw[17]
	c.shard = raw[18]
	copy(c.route[:], raw[19:51])
	c.event = EventID(raw[51:])
	if c.repo != repo || c.mode != mode || len(c.event) > MaxPublicationEventBytes {
		return zero, ErrInvalidArgument
	}
	expectedRoute, expectedShard, err := outboxRoute(repo, c.event)
	if err != nil || expectedShard != c.shard || expectedRoute != c.route {
		return zero, ErrInvalidArgument
	}
	return c, nil
}

// ListOutbox returns a bounded, repository-scoped page of unacknowledged outbox
// items ordered deterministically by (Partition, Route, Event) using an opaque
// stable cursor.
func (s *DurableOutbox) ListOutbox(ctx context.Context, scope Scope, query OutboxQuery) (OutboxPage, error) {
	return s.listRange(ctx, scope, 0, OutboxPartitions-1, false, outboxModePending, query)
}

// ListPartition returns a bounded page for a single partition. When
// includeAcked is true, acknowledged events remain replayable alongside pending
// events.
func (s *DurableOutbox) ListPartition(ctx context.Context, scope Scope, partition uint8, includeAcked bool, query OutboxQuery) (OutboxPage, error) {
	mode := outboxModePending
	if includeAcked {
		mode = outboxModeReplay
	}
	return s.listRange(ctx, scope, int(partition), int(partition), includeAcked, mode, query)
}

func (s *DurableOutbox) listRange(ctx context.Context, scope Scope, startShard, endShard int, includeAcked bool, mode byte, query OutboxQuery) (OutboxPage, error) {
	if err := query.Validate(); err != nil {
		return OutboxPage{}, err
	}
	if err := s.acquire(ctx); err != nil {
		return OutboxPage{}, err
	}
	defer s.release()
	op := OutboxOpList
	if includeAcked {
		op = OutboxOpReplay
	}
	if err := s.authorize(ctx, scope, op); err != nil {
		return OutboxPage{}, err
	}
	var hasCursor bool
	var cur outboxCursor
	if query.Cursor != "" {
		var err error
		cur, err = decodePartitionOutboxCursor(query.Cursor, scope.Repository, mode)
		if err != nil {
			return OutboxPage{}, err
		}
		if int(cur.shard) < startShard || int(cur.shard) > endShard {
			return OutboxPage{}, ErrInvalidArgument
		}
		hasCursor = true
		startShard = int(cur.shard)
	}

	limit := int(query.Limit)
	items := make([]OutboxItem, 0, min(limit, 32))
	var hasMore bool

	for shard := startShard; shard <= endShard && !hasMore; shard++ {
		if err := ctx.Err(); err != nil {
			return OutboxPage{}, err
		}
		var err error
		hasMore, err = s.collectShard(scope.Repository, uint8(shard), includeAcked, hasCursor && int(cur.shard) == shard, cur, limit, &items)
		if err != nil {
			return OutboxPage{}, err
		}
	}

	var nextCursor string
	if hasMore && len(items) > 0 {
		last := items[len(items)-1]
		route, shard, _ := outboxRoute(scope.Repository, last.ID)
		nextCursor = encodePartitionOutboxCursor(outboxCursor{
			repo:  scope.Repository,
			mode:  mode,
			shard: shard,
			route: route,
			event: last.ID,
		})
	}
	return OutboxPage{Items: items, NextCursor: nextCursor}, nil
}

func (s *DurableOutbox) collectShard(repo [16]byte, shard uint8, includeAcked, filterCursor bool, cur outboxCursor, limit int, items *[]OutboxItem) (bool, error) {
	s.partMu[shard].Lock()
	defer s.partMu[shard].Unlock()

	st, exists, err := s.readPartitionLocked(repo, shard)
	if err != nil || !exists {
		return false, err
	}
	startIdx := 0
	if filterCursor {
		probe := storedEvent{route: cur.route, event: cur.event}
		idx, found := slices.BinarySearchFunc(st.events, probe, compareStoredEvent)
		if found {
			idx++
		}
		startIdx = idx
	}
	for i := startIdx; i < len(st.events); i++ {
		ev := st.events[i]
		if !includeAcked && ev.acknowledged {
			continue
		}
		if len(*items) == limit {
			return true, nil
		}
		rec := cloneRecord(repo, shard, ev)
		*items = append(*items, rec.Item)
	}
	return false, nil
}

// CommitCheckpoint atomically persists or merges a consumer checkpoint
// (cursor, metadata, and processed event receipts) within one partition.
// Existing processed receipts and PortAcked=true flags are preserved across
// updates; conflicting event bindings fail with ErrConflict.
func (s *DurableOutbox) CommitCheckpoint(ctx context.Context, scope Scope, update CheckpointUpdate) (ConsumerCheckpoint, error) {
	if err := s.acquire(ctx); err != nil {
		return ConsumerCheckpoint{}, err
	}
	defer s.release()
	if err := s.authorize(ctx, scope, OutboxOpCheckpoint); err != nil {
		return ConsumerCheckpoint{}, err
	}
	if update.AckEvents {
		if err := s.authorize(ctx, scope, OutboxOpAck); err != nil {
			return ConsumerCheckpoint{}, err
		}
	}
	s.partMu[update.Partition].Lock()
	defer s.partMu[update.Partition].Unlock()

	st, _, err := s.readPartitionLocked(scope.Repository, update.Partition)
	if err != nil {
		return ConsumerCheckpoint{}, err
	}
	cpIdx, err := applyCheckpointLocked(st, scope, update, s.opts)
	if err != nil {
		return ConsumerCheckpoint{}, err
	}
	if err = s.writePartitionLocked(ctx, st); err != nil {
		return ConsumerCheckpoint{}, err
	}
	return cloneCheckpoint(scope.Repository, update.Partition, st.checkpoints[cpIdx]), nil
}

// GetCheckpoint reads the durable checkpoint for (consumerID, scope.Repository, partition).
func (s *DurableOutbox) GetCheckpoint(ctx context.Context, scope Scope, consumerID string, partition uint8) (ConsumerCheckpoint, error) {
	if consumerID == "" || len(consumerID) > MaxOutboxConsumerIDBytes {
		return ConsumerCheckpoint{}, ErrInvalidArgument
	}
	if err := s.acquire(ctx); err != nil {
		return ConsumerCheckpoint{}, err
	}
	defer s.release()
	if err := s.authorize(ctx, scope, OutboxOpReadCheckpoint); err != nil {
		return ConsumerCheckpoint{}, err
	}
	s.partMu[partition].Lock()
	defer s.partMu[partition].Unlock()

	st, exists, err := s.readPartitionLocked(scope.Repository, partition)
	if err != nil {
		return ConsumerCheckpoint{}, err
	}
	if !exists {
		return ConsumerCheckpoint{}, ErrNotFound
	}
	cpIdx, found := slices.BinarySearchFunc(st.checkpoints, storedCheckpoint{consumerID: consumerID}, func(a, b storedCheckpoint) int {
		return cmp.Compare(a.consumerID, b.consumerID)
	})
	if !found {
		return ConsumerCheckpoint{}, ErrNotFound
	}
	return cloneCheckpoint(scope.Repository, partition, st.checkpoints[cpIdx]), nil
}

// OutboxConsumer consumes at-least-once deliveries from a metadata.Port,
// deduplicating duplicate and out-of-order sibling events against durable
// per-partition checkpoints in DurableOutbox before acknowledging Port.
type OutboxConsumer struct {
	port       Port
	store      *DurableOutbox
	consumerID string
	partMu     [OutboxPartitions]sync.Mutex
}

// NewOutboxConsumer binds a consumer identity to a metadata.Port and durable
// checkpoint/outbox store.
func NewOutboxConsumer(port Port, store *DurableOutbox, consumerID string) (*OutboxConsumer, error) {
	if nilDependency(port) || store == nil {
		return nil, ErrFailedPrecondition
	}
	if consumerID == "" || len(consumerID) > MaxOutboxConsumerIDBytes {
		return nil, ErrInvalidArgument
	}
	return &OutboxConsumer{
		port:       port,
		store:      store,
		consumerID: strings.Clone(consumerID),
	}, nil
}

// IsProcessed reports whether consumerID has a durable checkpoint entry for
// (scope.Repository, eventID).
func (c *OutboxConsumer) IsProcessed(ctx context.Context, scope Scope, eventID EventID) (bool, CheckpointEntry, error) {
	if c == nil || c.store == nil {
		return false, CheckpointEntry{}, ErrFailedPrecondition
	}
	shard, err := OutboxPartition(scope.Repository, eventID)
	if err != nil {
		return false, CheckpointEntry{}, err
	}
	cp, err := c.store.GetCheckpoint(ctx, scope, c.consumerID, shard)
	if errors.Is(err, ErrNotFound) {
		return false, CheckpointEntry{}, nil
	}
	if err != nil {
		return false, CheckpointEntry{}, err
	}
	idx, found := slices.BinarySearchFunc(cp.Entries, CheckpointEntry{Event: eventID}, func(a, b CheckpointEntry) int {
		return cmp.Compare(a.Event, b.Event)
	})
	if !found {
		return false, CheckpointEntry{}, nil
	}
	return true, cp.Entries[idx], nil
}

// ConsumePage fetches one bounded page from Port.ListOutbox, deduplicates
// against durable partition checkpoints, persists replayable event + metadata
// + consumer checkpoint atomically, and acknowledges completed items on Port.
func (c *OutboxConsumer) ConsumePage(ctx context.Context, scope Scope, query OutboxQuery, handler OutboxHandler) (ConsumeResult, error) {
	var res ConsumeResult
	if c == nil || c.store == nil || nilDependency(c.port) {
		return res, ErrFailedPrecondition
	}
	if ctx == nil || handler == nil || len(query.Cursor) > MaxOutboxCursorBytes {
		return res, ErrInvalidArgument
	}
	if err := query.Validate(); err != nil {
		return res, err
	}
	if err := c.store.authorize(ctx, scope, OutboxOpCheckpoint); err != nil {
		return res, err
	}
	page, err := c.port.ListOutbox(ctx, scope, query)
	if err != nil {
		return res, err
	}
	if len(page.Items) > int(query.Limit) || len(page.NextCursor) > MaxOutboxCursorBytes {
		return res, ErrCorruptData
	}
	for _, item := range page.Items {
		if ValidateOutboxItem(item) != nil || item.Publication.Repository != scope.Repository {
			return res, ErrCorruptData
		}
	}
	res.Listed = len(page.Items)
	seenInPage := make(map[EventID]struct{}, len(page.Items))

	for _, item := range page.Items {
		if err = ctx.Err(); err != nil {
			return res, err
		}
		if err = c.processItem(ctx, scope, item, handler, seenInPage, &res); err != nil {
			return res, err
		}
	}
	res.NextCursor = strings.Clone(page.NextCursor)
	return res, nil
}

func (c *OutboxConsumer) processItem(ctx context.Context, scope Scope, item OutboxItem, handler OutboxHandler, seenInPage map[EventID]struct{}, res *ConsumeResult) error {
	shard, err := OutboxPartition(scope.Repository, item.ID)
	if err != nil {
		return err
	}
	c.partMu[shard].Lock()
	defer c.partMu[shard].Unlock()

	cp, err := c.store.GetCheckpoint(ctx, scope, c.consumerID, shard)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	var existing *CheckpointEntry
	if err == nil {
		idx, found := slices.BinarySearchFunc(cp.Entries, CheckpointEntry{Event: item.ID}, func(a, b CheckpointEntry) int {
			return cmp.Compare(a.Event, b.Event)
		})
		if found {
			e := cp.Entries[idx]
			existing = &e
		}
	}

	if existing != nil {
		if existing.Changeset != item.Publication.Changeset || existing.PublicationID != item.Publication.ID {
			return ErrConflict
		}
		res.Deduplicated++
		if _, ackedInPage := seenInPage[item.ID]; ackedInPage && existing.PortAcked {
			return nil
		}
		if err = c.port.AckOutbox(ctx, scope, item.ID); err != nil {
			return err
		}
		seenInPage[item.ID] = struct{}{}
		if !existing.PortAcked {
			if err = c.store.persistAndCheckpointInternal(ctx, scope,
				[]OutboxEventInput{{Publication: item.Publication}},
				&CheckpointUpdate{
					ConsumerID: c.consumerID,
					Partition:  shard,
					Processed: []CheckpointEntry{{
						Event:         item.ID,
						Changeset:     item.Publication.Changeset,
						PublicationID: item.Publication.ID,
						PortAcked:     true,
					}},
					AckEvents: true,
				},
				true,
			); err != nil {
				return err
			}
		}
		res.Acked++
		return nil
	}

	meta, err := handler(ctx, item)
	if err != nil {
		return err
	}
	if len(meta) > c.store.opts.MaxMetadataBytes {
		return ErrResourceExhausted
	}
	entry := CheckpointEntry{
		Event:         EventID(strings.Clone(string(item.ID))),
		Changeset:     item.Publication.Changeset,
		PublicationID: PublicationID(strings.Clone(string(item.Publication.ID))),
		PortAcked:     false,
		Metadata:      bytes.Clone(meta),
	}
	if err = c.store.persistAndCheckpointInternal(ctx, scope,
		[]OutboxEventInput{{Publication: item.Publication}},
		&CheckpointUpdate{
			ConsumerID: c.consumerID,
			Partition:  shard,
			Processed:  []CheckpointEntry{entry},
			AckEvents:  false,
		},
		true,
	); err != nil {
		return err
	}
	res.Processed++

	if err = c.port.AckOutbox(ctx, scope, item.ID); err != nil {
		return err
	}
	seenInPage[item.ID] = struct{}{}
	entry.PortAcked = true
	if _, err = c.store.CommitCheckpoint(ctx, scope, CheckpointUpdate{
		ConsumerID: c.consumerID,
		Partition:  shard,
		Processed:  []CheckpointEntry{entry},
		AckEvents:  true,
	}); err != nil {
		return err
	}
	res.Acked++
	return nil
}

// ReconcilePendingAcks finishes Port.AckOutbox for any durably checkpointed
// events whose PortAcked flag remained false across a prior crash/interruption.
func (c *OutboxConsumer) ReconcilePendingAcks(ctx context.Context, scope Scope, limit int) (int, error) {
	if c == nil || c.store == nil || nilDependency(c.port) {
		return 0, ErrFailedPrecondition
	}
	if ctx == nil || limit < 1 || limit > MaxOutboxEventsPerPartition*OutboxPartitions {
		return 0, ErrInvalidArgument
	}
	if err := c.store.authorize(ctx, scope, OutboxOpCheckpoint); err != nil {
		return 0, err
	}
	acked := 0
	for shard := 0; shard < OutboxPartitions && acked < limit; shard++ {
		if err := ctx.Err(); err != nil {
			return acked, err
		}
		c.partMu[shard].Lock()
		cp, err := c.store.GetCheckpoint(ctx, scope, c.consumerID, uint8(shard))
		if errors.Is(err, ErrNotFound) {
			c.partMu[shard].Unlock()
			continue
		}
		if err != nil {
			c.partMu[shard].Unlock()
			return acked, err
		}
		for _, entry := range cp.Entries {
			if entry.PortAcked {
				continue
			}
			if acked >= limit {
				break
			}
			if err = c.port.AckOutbox(ctx, scope, entry.Event); err != nil {
				c.partMu[shard].Unlock()
				return acked, err
			}
			pub := Publication{
				Repository: scope.Repository,
				Changeset:  entry.Changeset,
				ID:         entry.PublicationID,
				Event:      entry.Event,
			}
			if err = c.store.persistAndCheckpointInternal(ctx, scope,
				[]OutboxEventInput{{Publication: pub}},
				&CheckpointUpdate{
					ConsumerID: c.consumerID,
					Partition:  uint8(shard),
					Processed: []CheckpointEntry{{
						Event:         entry.Event,
						Changeset:     entry.Changeset,
						PublicationID: entry.PublicationID,
						PortAcked:     true,
					}},
					AckEvents: true,
				},
				true,
			); err != nil {
				c.partMu[shard].Unlock()
				return acked, err
			}
			acked++
		}
		c.partMu[shard].Unlock()
	}
	return acked, nil
}

// ConsumeAll reconciles any pending checkpoint acks and drains up to maxPages
// bounded pages from Port.ListOutbox.
func (c *OutboxConsumer) ConsumeAll(ctx context.Context, scope Scope, limit uint32, maxPages int, handler OutboxHandler) (ConsumeResult, error) {
	var total ConsumeResult
	if c == nil || c.store == nil || nilDependency(c.port) {
		return total, ErrFailedPrecondition
	}
	if ctx == nil || handler == nil || maxPages < 1 || maxPages > 1024 {
		return total, ErrInvalidArgument
	}
	if err := (OutboxQuery{Limit: limit}).Validate(); err != nil {
		return total, err
	}
	reconciled, err := c.ReconcilePendingAcks(ctx, scope, int(limit)*maxPages)
	total.Acked += reconciled
	if err != nil {
		return total, err
	}
	cursor := ""
	for page := 0; page < maxPages; page++ {
		res, err := c.ConsumePage(ctx, scope, OutboxQuery{Cursor: cursor, Limit: limit}, handler)
		total.Listed += res.Listed
		total.Processed += res.Processed
		total.Deduplicated += res.Deduplicated
		total.Acked += res.Acked
		total.NextCursor = res.NextCursor
		if err != nil {
			return total, err
		}
		if res.NextCursor == "" {
			break
		}
		cursor = res.NextCursor
	}
	return total, nil
}
