//go:build darwin || linux

package migration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"math"
	"os"
	"reflect"
	"sort"
	"sync"
	"syscall"

	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/storage/blob"
	"canopy.local/canopy/internal/storage/metadata"
)

const (
	ackJournalMagic        = "CNPYACK\x00"
	ackJournalVersion      = uint16(1)
	ackJournalHeaderSize   = 14 // magic(8) + version(2) + payloadLen(4)
	ackJournalDigestSize   = 32
	maxAckJournalFileBytes = 64 << 20
	maxAckPayloadBytes     = 256 << 10
	streamScratchBytes     = 32 << 10
)

var (
	ErrImportInvalid        = fmt.Errorf("invalid import argument: %w", metadata.ErrInvalidArgument)
	ErrImportUnauthorized   = fmt.Errorf("import unauthorized: %w", metadata.ErrPermissionDenied)
	ErrImportMissingParent  = fmt.Errorf("missing import parent: %w", metadata.ErrFailedPrecondition)
	ErrImportCycle          = fmt.Errorf("import parent cycle detected: %w", metadata.ErrFailedPrecondition)
	ErrImportConflict       = fmt.Errorf("import state conflict: %w", metadata.ErrConflict)
	ErrImportCorrupt        = fmt.Errorf("corrupt import data: %w", metadata.ErrCorruptData)
	ErrImportLimit          = fmt.Errorf("import resource limit exceeded: %w", metadata.ErrResourceExhausted)
	ErrImportOutcomeUnknown = fmt.Errorf("import outcome unknown: %w", metadata.ErrOutcomeUnknown)
	ErrImportUnavailable    = fmt.Errorf("import dependency unavailable: %w", metadata.ErrUnavailable)
)

type ImportOperation string

const (
	ImportOpEnqueue    ImportOperation = "enqueue"
	ImportOpUploadBlob ImportOperation = "upload_blob"
	ImportOpPublish    ImportOperation = "publish_changeset"
	ImportOpDrain      ImportOperation = "drain"
)

// ImportLimits bounds worker parallelism, in-flight DAG size, per-commit blobs,
// and streaming payload budgets.
type ImportLimits struct {
	MaxWorkers            int
	MaxQueuedCommits      int
	MaxPendingChildren    int
	MaxBlobsPerCommit     int
	MaxBlobBytes          uint64
	MaxChangesetPayload   uint64
	MaxJournalBytes       int64
	MaxJournalRecordBytes int
}

// DefaultImportLimits returns finite protocol-safe concurrency and size bounds.
func DefaultImportLimits() ImportLimits {
	return ImportLimits{
		MaxWorkers:            4,
		MaxQueuedCommits:      4096,
		MaxPendingChildren:    1024,
		MaxBlobsPerCommit:     4096,
		MaxBlobBytes:          16 << 20,
		MaxChangesetPayload:   16 << 20,
		MaxJournalBytes:       maxAckJournalFileBytes,
		MaxJournalRecordBytes: maxAckPayloadBytes + ackJournalHeaderSize + ackJournalDigestSize,
	}
}

func (l ImportLimits) validate() error {
	if l.MaxWorkers < 1 || l.MaxWorkers > 64 ||
		l.MaxQueuedCommits < 1 || l.MaxQueuedCommits > 100000 ||
		l.MaxPendingChildren < 1 || l.MaxPendingChildren > 100000 ||
		l.MaxBlobsPerCommit < 1 || l.MaxBlobsPerCommit > 65536 {
		return ErrImportInvalid
	}
	if l.MaxBlobBytes > model.MaxBlobPayload ||
		l.MaxChangesetPayload == 0 || l.MaxChangesetPayload > model.MaxChangesetPayload ||
		l.MaxJournalBytes <= 0 || l.MaxJournalBytes > maxAckJournalFileBytes ||
		l.MaxJournalRecordBytes <= ackJournalHeaderSize+ackJournalDigestSize ||
		l.MaxJournalRecordBytes > maxAckPayloadBytes+ackJournalHeaderSize+ackJournalDigestSize ||
		int64(l.MaxJournalRecordBytes) > l.MaxJournalBytes {
		return ErrImportInvalid
	}
	return nil
}

// ImportAuthorizer validates caller authorization before queue mutations, uploads, or publishing.
type ImportAuthorizer interface {
	AuthorizeImport(ctx context.Context, scope metadata.Scope, op ImportOperation) error
}

// BlobUploader receives one streaming canonical v1 blob frame of exact DeclaredSize bytes.
type BlobUploader interface {
	UploadBlob(ctx context.Context, scope metadata.Scope, id model.BlobID, declaredPayload uint64, canonicalFrame io.Reader, mutationKey string) error
}

// LocalBlobUploader adapts *blob.Filesystem to BlobUploader with streaming puts.
type LocalBlobUploader struct {
	FS *blob.Filesystem
}

func (u *LocalBlobUploader) UploadBlob(ctx context.Context, _ metadata.Scope, id model.BlobID, declaredPayload uint64, canonicalFrame io.Reader, _ string) error {
	if u == nil || u.FS == nil {
		return ErrImportInvalid
	}
	_, err := u.FS.Put(ctx, id, declaredPayload, canonicalFrame)
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, blob.ErrOutcomeUnknown):
		return errors.Join(ErrImportOutcomeUnknown, err)
	case errors.Is(err, blob.ErrResourceExhausted):
		return errors.Join(ErrImportLimit, err)
	case errors.Is(err, blob.ErrCorruptData):
		return errors.Join(ErrImportCorrupt, err)
	case errors.Is(err, blob.ErrInvalidArgument):
		return errors.Join(ErrImportInvalid, err)
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return err
	default:
		return errors.Join(ErrImportUnavailable, err)
	}
}

// ChangesetPublisher publishes parent-ordered native changesets and confirms durable publications.
type ChangesetPublisher interface {
	PublishChangeset(ctx context.Context, scope metadata.Scope, req metadata.PublishRequest) (metadata.Publication, error)
	GetPublication(ctx context.Context, scope metadata.Scope, id model.ChangesetID) (metadata.Publication, error)
}

// MappingRecorder durably binds committed source commits to native changeset IDs.
type MappingRecorder interface {
	RecordMapping(ctx context.Context, req SourceMappingRequest) (SourceMapping, error)
	GetBySource(ctx context.Context, repo [16]byte, src SourceObjectRef) (SourceMapping, error)
}

// BlobStreamSource provides bounded two-pass streaming access to raw blob bytes
// without loading entire multi-megabyte blobs into memory.
type BlobStreamSource struct {
	DeclaredSize uint64
	ExpectedID   *model.BlobID
	Open         func(ctx context.Context) (io.ReadCloser, error)
}

// BytesBlobSource wraps an in-memory payload as a streaming BlobStreamSource for tests/small objects.
func BytesBlobSource(data []byte) *BlobStreamSource {
	cp := bytes.Clone(data)
	return &BlobStreamSource{
		DeclaredSize: uint64(len(cp)),
		Open: func(context.Context) (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(cp)), nil
		},
	}
}

// ImportFileSpec describes one file operation in an imported commit.
// Non-delete operations specify either a streaming BlobStreamSource (uploaded
// before commit publication) or a pre-uploaded canonical BlobID (streamed directly
// while parsing a fast-export stream without retaining blob payloads in RAM).
type ImportFileSpec struct {
	Path   model.Path
	Tag    model.OperationTag
	Blob   *BlobStreamSource
	BlobID *model.BlobID
}

// ImportCommitTask describes one source commit entering the parent-causal scheduler.
type ImportCommitTask struct {
	Scope             metadata.Scope
	Source            SourceObjectRef
	Parents           []SourceObjectRef
	Author            model.Metadata
	Committer         *model.Metadata
	Message           []byte
	Encoding          []byte
	Files             []ImportFileSpec
	RawSourceBlob     *model.BlobID
	RawSourceBytes    []byte
	RawSourceVerified bool
	Signature         *SourceSignatureProvenance
	MutationKey       string
}

// AcknowledgedCommit records a durably published, parent-complete, mapped native commit.
type AcknowledgedCommit struct {
	Repository    [16]byte
	Source        SourceObjectRef
	NativeID      model.ChangesetID
	PublicationID metadata.PublicationID
	EventID       metadata.EventID
	ParentIDs     []model.ChangesetID
	TaskDigest    [32]byte
}

// ImportAckJournal durably persists verified post-publish acknowledgments across crashes.
type ImportAckJournal struct {
	mu         sync.Mutex
	root       *os.Root
	lockFile   *os.File
	logFile    *os.File
	limits     ImportLimits
	syncFn     func(*os.File) error
	totalBytes int64
	tainted    error
	closed     bool
	acked      map[string]AcknowledgedCommit
}

// OpenImportAckJournal opens or creates a private 0700 directory for durable post-publish acks.
func OpenImportAckJournal(dir string, limits ImportLimits) (*ImportAckJournal, error) {
	return openImportAckJournal(dir, limits, nil)
}

func openImportAckJournal(dir string, limits ImportLimits, syncFn func(*os.File) error) (*ImportAckJournal, error) {
	if dir == "" || limits.validate() != nil {
		return nil, ErrImportInvalid
	}
	dirFile, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if err != nil {
		return nil, errors.Join(ErrImportUnavailable, err)
	}
	defer func() { _ = dirFile.Close() }()

	linfo, err := os.Lstat(dir)
	if err != nil {
		return nil, errors.Join(ErrImportUnavailable, err)
	}
	dinfo, err := dirFile.Stat()
	if err != nil {
		return nil, errors.Join(ErrImportUnavailable, err)
	}
	if !secureJournalInfo(linfo, os.ModeDir|0700, true) || !secureJournalInfo(dinfo, os.ModeDir|0700, true) || !os.SameFile(linfo, dinfo) {
		return nil, ErrImportInvalid
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, errors.Join(ErrImportUnavailable, err)
	}
	cleanRoot := true
	defer func() {
		if cleanRoot {
			_ = root.Close()
		}
	}()

	dotInfo, err := root.Lstat(".")
	if err != nil || !secureJournalInfo(dotInfo, os.ModeDir|0700, true) || !os.SameFile(dinfo, dotInfo) {
		return nil, ErrImportInvalid
	}

	lockFile, newLock, err := openJournalFile(root, "ACK.LOCK")
	if err != nil {
		return nil, err
	}
	cleanLock := true
	defer func() {
		if cleanLock {
			_ = lockFile.Close()
		}
	}()
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, errors.Join(ErrImportConflict, err)
	}
	if newLock {
		if err := dirFile.Sync(); err != nil {
			return nil, errors.Join(ErrImportUnavailable, err)
		}
	}

	logFile, newLog, err := openJournalFile(root, "acks.log")
	if err != nil {
		return nil, err
	}
	cleanLog := true
	defer func() {
		if cleanLog {
			_ = logFile.Close()
		}
	}()
	if newLog {
		if err := dirFile.Sync(); err != nil {
			return nil, errors.Join(ErrImportUnavailable, err)
		}
	}

	j := &ImportAckJournal{
		root:     root,
		lockFile: lockFile,
		logFile:  logFile,
		limits:   limits,
		syncFn:   syncFn,
		acked:    make(map[string]AcknowledgedCommit),
	}
	if err := j.replay(); err != nil {
		return nil, err
	}
	cleanRoot, cleanLock, cleanLog = false, false, false
	return j, nil
}

func openJournalFile(root *os.Root, name string) (*os.File, bool, error) {
	before, err := root.Lstat(name)
	created := false
	if errors.Is(err, os.ErrNotExist) {
		created = true
	} else if err != nil {
		return nil, false, errors.Join(ErrImportUnavailable, err)
	} else if !secureJournalInfo(before, 0600, false) {
		return nil, false, ErrImportCorrupt
	}
	f, err := root.OpenFile(name, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, false, errors.Join(ErrImportUnavailable, err)
	}
	info, err := f.Stat()
	if err != nil || !secureJournalInfo(info, 0600, false) || (!created && !os.SameFile(before, info)) {
		_ = f.Close()
		return nil, false, ErrImportCorrupt
	}
	return f, created, nil
}

func (j *ImportAckJournal) Close() error {
	if j == nil {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed {
		return nil
	}
	j.closed = true
	var errs []error
	if j.logFile != nil {
		errs = append(errs, j.logFile.Close())
	}
	if j.lockFile != nil {
		_ = syscall.Flock(int(j.lockFile.Fd()), syscall.LOCK_UN)
		errs = append(errs, j.lockFile.Close())
	}
	if j.root != nil {
		errs = append(errs, j.root.Close())
	}
	return errors.Join(errs...)
}

func (j *ImportAckJournal) Get(repo [16]byte, src SourceObjectRef) (AcknowledgedCommit, bool) {
	if j == nil || src.Validate() != nil {
		return AcknowledgedCommit{}, false
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	rec, ok := j.acked[sourceKey(repo, src)]
	if !ok {
		return AcknowledgedCommit{}, false
	}
	return cloneAck(rec), true
}

func (j *ImportAckJournal) All() []AcknowledgedCommit {
	if j == nil {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	out := make([]AcknowledgedCommit, 0, len(j.acked))
	for _, rec := range j.acked {
		out = append(out, cloneAck(rec))
	}
	return out
}

func (j *ImportAckJournal) appendAck(rec AcknowledgedCommit) error {
	if err := validateAckRecord(rec); err != nil {
		return err
	}
	payload := encodeAckRecord(rec)
	if len(payload) > maxAckPayloadBytes {
		return ErrImportLimit
	}
	frameSize := ackJournalHeaderSize + len(payload) + ackJournalDigestSize
	if frameSize > j.limits.MaxJournalRecordBytes {
		return ErrImportLimit
	}

	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed {
		return ErrImportInvalid
	}
	if j.tainted != nil {
		return j.tainted
	}
	key := sourceKey(rec.Repository, rec.Source)
	if existing, ok := j.acked[key]; ok {
		if acksEqual(existing, rec) {
			return nil
		}
		return ErrImportConflict
	}
	if int64(frameSize) > j.limits.MaxJournalBytes-j.totalBytes {
		return ErrImportLimit
	}

	frame := make([]byte, frameSize)
	copy(frame[:8], ackJournalMagic)
	binary.BigEndian.PutUint16(frame[8:10], ackJournalVersion)
	binary.BigEndian.PutUint32(frame[10:14], uint32(len(payload)))
	copy(frame[14:14+len(payload)], payload)
	sum := sha256.Sum256(frame[:14+len(payload)])
	copy(frame[14+len(payload):], sum[:])

	prev := j.totalBytes
	if _, err := j.logFile.Seek(prev, io.SeekStart); err != nil {
		return errors.Join(ErrImportUnavailable, err)
	}
	if err := importWriteAll(j.logFile, frame); err != nil {
		j.rollbackAppend(prev)
		return errors.Join(ErrImportOutcomeUnknown, err)
	}
	if err := j.syncLocked(); err != nil {
		j.rollbackAppend(prev)
		return errors.Join(ErrImportOutcomeUnknown, err)
	}
	j.totalBytes = prev + int64(frameSize)
	j.acked[key] = cloneAck(rec)
	return nil
}

func (j *ImportAckJournal) syncLocked() error {
	if j.syncFn != nil {
		return j.syncFn(j.logFile)
	}
	return j.logFile.Sync()
}

func (j *ImportAckJournal) rollbackAppend(prev int64) {
	if tErr := j.logFile.Truncate(prev); tErr != nil {
		j.tainted = errors.Join(ErrImportCorrupt, tErr)
		return
	}
	if sErr := j.syncLocked(); sErr != nil {
		j.tainted = errors.Join(ErrImportCorrupt, sErr)
	}
}

func (j *ImportAckJournal) replay() error {
	info, err := j.logFile.Stat()
	if err != nil {
		return errors.Join(ErrImportUnavailable, err)
	}
	if info.Size() > j.limits.MaxJournalBytes {
		return ErrImportLimit
	}
	if _, err := j.logFile.Seek(0, io.SeekStart); err != nil {
		return errors.Join(ErrImportUnavailable, err)
	}
	var offset int64
	for offset < info.Size() {
		var hdr [ackJournalHeaderSize]byte
		if _, err := io.ReadFull(j.logFile, hdr[:]); err != nil {
			return ErrImportCorrupt
		}
		if string(hdr[:8]) != ackJournalMagic {
			return ErrImportCorrupt
		}
		ver := binary.BigEndian.Uint16(hdr[8:10])
		plen := binary.BigEndian.Uint32(hdr[10:14])
		frameSize := int64(ackJournalHeaderSize) + int64(plen) + ackJournalDigestSize
		if ver != ackJournalVersion || int(plen) > maxAckPayloadBytes ||
			frameSize > int64(j.limits.MaxJournalRecordBytes) || offset+frameSize > info.Size() {
			return ErrImportCorrupt
		}
		buf := make([]byte, int(plen)+ackJournalDigestSize)
		if _, err := io.ReadFull(j.logFile, buf); err != nil {
			return ErrImportCorrupt
		}
		h := sha256.New()
		h.Write(hdr[:])
		h.Write(buf[:plen])
		var want [ackJournalDigestSize]byte
		copy(want[:], h.Sum(nil))
		if !bytes.Equal(buf[plen:], want[:]) {
			return ErrImportCorrupt
		}
		rec, err := decodeAckRecord(buf[:plen])
		if err != nil {
			return ErrImportCorrupt
		}
		key := sourceKey(rec.Repository, rec.Source)
		if _, dup := j.acked[key]; dup {
			return ErrImportCorrupt
		}
		j.acked[key] = rec
		offset += frameSize
	}
	j.totalBytes = offset
	return nil
}

type nodeState uint8

const (
	nodePending nodeState = iota + 1
	nodeReady
	nodeRunning
	nodeAcknowledged
	nodeFailed
)

type importNode struct {
	key        string
	task       ImportCommitTask
	parentKeys []string
	unresolved map[string]struct{}
	dependents []*importNode
	state      nodeState
	ack        AcknowledgedCommit
	err        error
}

// ImportScheduler coordinates bounded parallel parent-before-child native imports
// with streaming blob uploads and crash-safe post-publish acknowledgment.
type ImportScheduler struct {
	auth      ImportAuthorizer
	blobs     BlobUploader
	publisher ChangesetPublisher
	mappings  MappingRecorder
	journal   *ImportAckJournal
	limits    ImportLimits

	mu         sync.Mutex
	nodes      map[string]*importNode
	ready      []*importNode
	notifyCh   chan struct{}
	pendingCnt int
	inflight   int
	peakActive int
	draining   bool
	firstErr   error
	closed     bool
}

// NewImportScheduler constructs a bounded parent-causal import scheduler.
// mappings and journal are optional if callers manage mapping/checkpoint persistence
// externally, though production deployments supply both.
func NewImportScheduler(
	auth ImportAuthorizer,
	blobs BlobUploader,
	publisher ChangesetPublisher,
	mappings MappingRecorder,
	journal *ImportAckJournal,
	limits ImportLimits,
) (*ImportScheduler, error) {
	if importNilDep(auth) || importNilDep(blobs) || importNilDep(publisher) || limits.validate() != nil {
		return nil, ErrImportInvalid
	}
	s := &ImportScheduler{
		auth:      auth,
		blobs:     blobs,
		publisher: publisher,
		mappings:  mappings,
		journal:   journal,
		limits:    limits,
		nodes:     make(map[string]*importNode),
		notifyCh:  make(chan struct{}, 1),
	}
	if journal != nil {
		for _, rec := range journal.All() {
			key := sourceKey(rec.Repository, rec.Source)
			s.nodes[key] = &importNode{
				key:   key,
				state: nodeAcknowledged,
				ack:   rec,
			}
		}
	}
	return s, nil
}

// EnqueueCommit validates and registers one commit into the causal DAG in any order
// (including children arriving before their linear or merge parents).
func (s *ImportScheduler) EnqueueCommit(ctx context.Context, task ImportCommitTask) error {
	if s == nil || ctx == nil {
		return ErrImportInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.authorize(ctx, task.Scope, ImportOpEnqueue); err != nil {
		return err
	}
	cloned, err := validateAndCloneTask(task, s.limits)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrImportInvalid
	}
	if s.firstErr != nil {
		return s.firstErr
	}

	key := sourceKey(cloned.Scope.Repository, cloned.Source)
	taskDigest := computeTaskDigest(cloned)
	if existing, exists := s.nodes[key]; exists {
		if existing.state == nodeAcknowledged &&
			existing.ack.Source.System == cloned.Source.System &&
			len(existing.ack.ParentIDs) == len(cloned.Parents) &&
			existing.ack.TaskDigest == taskDigest &&
			s.acknowledgedParentsMatchLocked(cloned.Scope.Repository, cloned.Parents, existing.ack.ParentIDs) {
			return nil
		}
		return ErrImportConflict
	}
	if s.pendingCnt >= s.limits.MaxQueuedCommits {
		return ErrImportLimit
	}

	parentKeys := make([]string, len(cloned.Parents))
	for i, p := range cloned.Parents {
		pk := sourceKey(cloned.Scope.Repository, p)
		if pk == key {
			return ErrImportCycle
		}
		parentKeys[i] = pk
	}

	node := &importNode{
		key:        key,
		task:       cloned,
		parentKeys: parentKeys,
		unresolved: make(map[string]struct{}),
		state:      nodePending,
	}

	// Collect dependents already queued earlier out-of-order whose parent is this node.
	var newDependents []*importNode
	for _, other := range s.nodes {
		if other.state == nodeAcknowledged {
			continue
		}
		if _, waitsOnMe := other.unresolved[key]; waitsOnMe {
			newDependents = append(newDependents, other)
		}
	}

	// Detect cycles: if any transitive descendant of node is in node's parents, inserting node creates a cycle.
	if len(newDependents) > 0 && reachesAny(newDependents, parentKeys) {
		return ErrImportCycle
	}

	// Wire parents -> node and node -> waiting children with full rollback on limit errors.
	var addedParents []*importNode
	for _, pk := range parentKeys {
		pNode, exists := s.nodes[pk]
		if exists && pNode.state == nodeAcknowledged {
			continue
		}
		if _, dup := node.unresolved[pk]; !dup {
			node.unresolved[pk] = struct{}{}
			if exists {
				if len(pNode.dependents) >= s.limits.MaxPendingChildren {
					for _, ap := range addedParents {
						removeDependent(ap, node)
					}
					return ErrImportLimit
				}
				pNode.dependents = append(pNode.dependents, node)
				addedParents = append(addedParents, pNode)
			}
		}
	}
	for _, dep := range newDependents {
		if len(node.dependents) >= s.limits.MaxPendingChildren {
			for _, ap := range addedParents {
				removeDependent(ap, node)
			}
			return ErrImportLimit
		}
		node.dependents = append(node.dependents, dep)
	}

	s.nodes[key] = node
	s.pendingCnt++
	if len(node.unresolved) == 0 {
		node.state = nodeReady
		s.ready = append(s.ready, node)
		s.signalChange()
	}
	return nil
}

// Drain executes all ready and newly unblocked commits across up to MaxWorkers
// bounded sibling workers. Fails closed if any parent is missing, cyclic, fails
// upload/publication/mapping, or if any dangling unacknowledged commits remain.
func (s *ImportScheduler) Drain(ctx context.Context) error {
	if s == nil || ctx == nil {
		return ErrImportInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return ErrImportInvalid
	}
	if s.draining {
		s.mu.Unlock()
		return ErrImportConflict
	}
	if s.firstErr != nil {
		err := s.firstErr
		s.mu.Unlock()
		return err
	}
	var authScopes []metadata.Scope
	seenScopes := make(map[string]struct{})
	for _, n := range s.nodes {
		if n.state == nodeAcknowledged {
			continue
		}
		sk := fmt.Sprintf("%x:%s:%s:%d", n.task.Scope.Repository, n.task.Scope.Principal, n.task.Scope.Session, n.task.Scope.PolicyVersion)
		if _, seen := seenScopes[sk]; !seen {
			seenScopes[sk] = struct{}{}
			authScopes = append(authScopes, n.task.Scope)
		}
	}
	s.draining = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.draining = false
		s.mu.Unlock()
	}()

	for _, sc := range authScopes {
		if err := s.authorize(ctx, sc, ImportOpDrain); err != nil {
			return err
		}
	}

	workCh := make(chan *importNode)
	var wg sync.WaitGroup
	workerCtx, cancelWorkers := context.WithCancel(ctx)
	defer cancelWorkers()

	for i := 0; i < s.limits.MaxWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for node := range workCh {
				s.processNode(workerCtx, node)
			}
		}()
	}

	var terminalErr error
	dispatchSignal := make(chan struct{}, 1)
	notify := func() {
		select {
		case dispatchSignal <- struct{}{}:
		default:
		}
	}

	for {
		var next *importNode
		done := false

		s.mu.Lock()
		if s.firstErr != nil {
			terminalErr = s.firstErr
			done = true
		} else if len(s.ready) > 0 && s.inflight < s.limits.MaxWorkers {
			next = s.ready[0]
			s.ready = s.ready[1:]
			next.state = nodeRunning
			s.inflight++
			if s.inflight > s.peakActive {
				s.peakActive = s.inflight
			}
		} else if len(s.ready) == 0 && s.inflight == 0 {
			// Nothing ready and nothing running: either all queued commits succeeded or
			// unresolved dangling parents / cycles block remaining nodes.
			done = true
			if s.pendingCnt > 0 {
				terminalErr = s.classifyBlockedLocked()
			}
		}
		s.mu.Unlock()

		if done {
			break
		}
		if next != nil {
			select {
			case workCh <- next:
				// If more ready work exists, keep loop spinning.
				notify()
				continue
			case <-ctx.Done():
				s.mu.Lock()
				next.state = nodeReady
				s.ready = append([]*importNode{next}, s.ready...)
				s.inflight--
				if s.firstErr == nil {
					s.firstErr = ctx.Err()
				}
				terminalErr = s.firstErr
				s.mu.Unlock()
			}
			break
		}

		// Wait until a worker finishes (via s.notifyOnComplete) or ctx cancels.
		select {
		case <-ctx.Done():
			s.mu.Lock()
			if s.firstErr == nil {
				s.firstErr = ctx.Err()
			}
			terminalErr = s.firstErr
			s.mu.Unlock()
		case <-s.notifyCh:
		case <-dispatchSignal:
		}
		if terminalErr != nil {
			break
		}
	}

	cancelWorkers()
	close(workCh)
	wg.Wait()

	s.mu.Lock()
	defer s.mu.Unlock()
	if terminalErr != nil {
		return terminalErr
	}
	if s.firstErr != nil {
		return s.firstErr
	}
	if s.pendingCnt != 0 {
		return s.classifyBlockedLocked()
	}
	return nil
}

// Acknowledged returns a snapshot of all verified acknowledged commits.
func (s *ImportScheduler) Acknowledged() []AcknowledgedCommit {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []AcknowledgedCommit
	for _, n := range s.nodes {
		if n.state == nodeAcknowledged {
			out = append(out, cloneAck(n.ack))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return bytes.Compare(out[i].Source.OID, out[j].Source.OID) < 0
	})
	return out
}

// IsAcknowledged reports whether a specific source commit reached durable post-publish acknowledgment.
func (s *ImportScheduler) IsAcknowledged(repo [16]byte, src SourceObjectRef) bool {
	if s == nil || src.Validate() != nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.nodes[sourceKey(repo, src)]
	return ok && n.state == nodeAcknowledged
}

// PeakConcurrency returns the observed maximum simultaneously executing commit workers.
func (s *ImportScheduler) PeakConcurrency() int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.peakActive
}

func (s *ImportScheduler) signalChange() {
	select {
	case s.notifyCh <- struct{}{}:
	default:
	}
}

func (s *ImportScheduler) processNode(ctx context.Context, node *importNode) {
	ack, err := s.executeCommit(ctx, node)

	s.mu.Lock()
	s.inflight--
	if err != nil {
		node.state = nodeFailed
		node.err = err
		if s.firstErr == nil {
			s.firstErr = err
		}
		s.mu.Unlock()
		s.signalChange()
		return
	}

	node.state = nodeAcknowledged
	node.ack = ack
	s.pendingCnt--
	for _, child := range node.dependents {
		if child.state != nodePending {
			continue
		}
		delete(child.unresolved, node.key)
		if len(child.unresolved) == 0 {
			child.state = nodeReady
			s.ready = append(s.ready, child)
		}
	}
	s.mu.Unlock()
	s.signalChange()
}

func (s *ImportScheduler) executeCommit(ctx context.Context, node *importNode) (AcknowledgedCommit, error) {
	task := node.task
	if err := ctx.Err(); err != nil {
		return AcknowledgedCommit{}, err
	}

	// 1. Collect and verify exact ordered native parent IDs from ALREADY-acknowledged parents.
	//    Re-verify every parent's durable Publication BEFORE touching child publication.
	s.mu.Lock()
	parentNativeIDs := make([]model.ChangesetID, len(node.parentKeys))
	for i, pk := range node.parentKeys {
		pNode, ok := s.nodes[pk]
		if !ok || pNode.state != nodeAcknowledged || pNode.ack.NativeID.Validate() != nil {
			s.mu.Unlock()
			return AcknowledgedCommit{}, ErrImportMissingParent
		}
		parentNativeIDs[i] = pNode.ack.NativeID
	}
	s.mu.Unlock()

	for _, pid := range parentNativeIDs {
		pub, err := s.publisher.GetPublication(ctx, task.Scope, pid)
		if err != nil {
			return AcknowledgedCommit{}, classifyImportErr(err, ErrImportMissingParent)
		}
		if pub.Repository != task.Scope.Repository || pub.Changeset != pid {
			return AcknowledgedCommit{}, ErrImportCorrupt
		}
	}

	// 2. Stream-verify & stream-upload every distinct blob referenced by this commit.
	if err := s.authorize(ctx, task.Scope, ImportOpUploadBlob); err != nil {
		return AcknowledgedCommit{}, err
	}
	ops := make([]model.Operation, 0, len(task.Files))
	uploadedBlobs := make(map[model.BlobID]struct{}, len(task.Files))
	for idx, spec := range task.Files {
		if spec.Tag == model.Delete {
			op, err := model.NewOperation(spec.Path, model.Delete, nil)
			if err != nil {
				return AcknowledgedCommit{}, errors.Join(ErrImportInvalid, err)
			}
			ops = append(ops, op)
			continue
		}
		var bid model.BlobID
		if spec.BlobID != nil {
			if err := spec.BlobID.Validate(); err != nil {
				return AcknowledgedCommit{}, errors.Join(ErrImportInvalid, err)
			}
			bid = *spec.BlobID
		} else {
			if spec.Blob.ExpectedID != nil {
				if _, alreadyUploaded := uploadedBlobs[*spec.Blob.ExpectedID]; alreadyUploaded {
					bid = *spec.Blob.ExpectedID
					targetCopy := bid
					op, err := model.NewOperation(spec.Path, spec.Tag, &targetCopy)
					if err != nil {
						return AcknowledgedCommit{}, errors.Join(ErrImportInvalid, err)
					}
					ops = append(ops, op)
					continue
				}
			}
			var err error
			bid, err = s.streamUploadBlob(ctx, task.Scope, spec.Blob, fmt.Sprintf("%s:blob:%d", task.MutationKey, idx))
			if err != nil {
				return AcknowledgedCommit{}, err
			}
			uploadedBlobs[bid] = struct{}{}
		}
		targetCopy := bid
		op, err := model.NewOperation(spec.Path, spec.Tag, &targetCopy)
		if err != nil {
			return AcknowledgedCommit{}, errors.Join(ErrImportInvalid, err)
		}
		ops = append(ops, op)
	}

	// 3. Construct canonical Changeset with exact ordered resolved parent IDs and validate bounds.
	csInput := model.ChangesetInput{
		RepoID:     task.Scope.Repository,
		Parents:    parentNativeIDs,
		Author:     task.Author,
		Committer:  task.Committer,
		Message:    bytes.Clone(task.Message),
		Encoding:   cloneOptionalBytes(task.Encoding),
		Operations: ops,
	}
	cs, err := model.NewChangeset(csInput)
	if err != nil {
		return AcknowledgedCommit{}, errors.Join(ErrImportInvalid, err)
	}
	if cs.PayloadSize() > s.limits.MaxChangesetPayload {
		return AcknowledgedCommit{}, ErrImportLimit
	}
	csID, err := model.HashChangeset(ctx, cs)
	if err != nil {
		return AcknowledgedCommit{}, errors.Join(ErrImportCorrupt, err)
	}

	// 4. Authorize & durably publish native Changeset using canonical metadata.PublicationRequestDigest.
	if err := s.authorize(ctx, task.Scope, ImportOpPublish); err != nil {
		return AcknowledgedCommit{}, err
	}
	pubReq := metadata.PublishRequest{
		Mutation: metadata.Mutation{
			Key: task.MutationKey,
		},
		ID:        csID,
		Changeset: cs,
		Event:     metadata.EventID("mig-" + task.MutationKey),
	}
	reqDigest, err := metadata.PublicationRequestDigest(ctx, task.Scope, pubReq)
	if err != nil {
		return AcknowledgedCommit{}, errors.Join(ErrImportInvalid, err)
	}
	pubReq.Mutation.RequestDigest = reqDigest
	pub, err := s.publisher.PublishChangeset(ctx, task.Scope, pubReq)
	if err != nil {
		return AcknowledgedCommit{}, classifyImportErr(err, ErrImportUnavailable)
	}
	if pub.Repository != task.Scope.Repository || pub.Changeset != csID || pub.ID == "" || pub.Event == "" {
		return AcknowledgedCommit{}, ErrImportCorrupt
	}

	// 5. Record durable source->native mapping BEFORE acknowledging completion.
	if !importNilDep(s.mappings) {
		rawBlob, err := resolveRawSourceBlob(ctx, task)
		if err != nil {
			return AcknowledgedCommit{}, err
		}
		_, err = s.mappings.RecordMapping(ctx, SourceMappingRequest{
			Version:           MappingProfileVersion,
			Repository:        task.Scope.Repository,
			Source:            task.Source.Clone(),
			NativeID:          csID.TypedID(),
			RawSourceBlob:     rawBlob,
			RawSourceVerified: task.RawSourceVerified,
			RawSourceBytes:    bytes.Clone(task.RawSourceBytes),
			Signature:         task.Signature.Clone(),
			MutationKey:       "map-" + task.MutationKey,
		})
		if err != nil {
			return AcknowledgedCommit{}, classifyImportErr(err, ErrImportUnavailable)
		}
	}

	rec := AcknowledgedCommit{
		Repository:    task.Scope.Repository,
		Source:        task.Source.Clone(),
		NativeID:      csID,
		PublicationID: pub.ID,
		EventID:       pub.Event,
		ParentIDs:     parentNativeIDs,
		TaskDigest:    computeTaskDigest(task),
	}

	// 6. Persist durable post-publish acknowledgment ONLY after all steps 1-5 succeeded.
	if s.journal != nil {
		if err := s.journal.appendAck(rec); err != nil {
			return AcknowledgedCommit{}, err
		}
	}
	return rec, nil
}

func (s *ImportScheduler) streamUploadBlob(ctx context.Context, scope metadata.Scope, src *BlobStreamSource, mutationKey string) (model.BlobID, error) {
	if src == nil || src.Open == nil {
		return model.BlobID{}, ErrImportInvalid
	}
	if src.DeclaredSize > s.limits.MaxBlobBytes {
		return model.BlobID{}, ErrImportLimit
	}
	if err := model.ValidatePayloadLength(model.BlobKind, src.DeclaredSize); err != nil {
		return model.BlobID{}, errors.Join(ErrImportLimit, err)
	}

	var id model.BlobID
	if src.ExpectedID != nil {
		if err := src.ExpectedID.Validate(); err != nil {
			return model.BlobID{}, errors.Join(ErrImportInvalid, err)
		}
		id = *src.ExpectedID
	} else {
		r1, err := src.Open(ctx)
		if err != nil {
			return model.BlobID{}, classifyImportErr(err, ErrImportUnavailable)
		}
		computed, hashErr := model.HashBlob(ctx, src.DeclaredSize, r1)
		closeErr := r1.Close()
		if hashErr != nil {
			return model.BlobID{}, errors.Join(ErrImportCorrupt, hashErr)
		}
		if closeErr != nil {
			return model.BlobID{}, errors.Join(ErrImportUnavailable, closeErr)
		}
		id = computed
	}

	r2, err := src.Open(ctx)
	if err != nil {
		return model.BlobID{}, classifyImportErr(err, ErrImportUnavailable)
	}
	frameReader := newStreamingCanonicalBlobReader(ctx, id, src.DeclaredSize, r2)
	uploadErr := s.blobs.UploadBlob(ctx, scope, id, src.DeclaredSize, frameReader, mutationKey)
	closeErr := frameReader.Close()
	if uploadErr != nil {
		return model.BlobID{}, classifyImportErr(uploadErr, ErrImportUnavailable)
	}
	if closeErr != nil {
		return model.BlobID{}, classifyImportErr(closeErr, ErrImportUnavailable)
	}
	return id, nil
}

// streamingCanonicalBlobReader emits "[CANOPY\x00OBJ\x00][v1][kind=1][u64 len]" followed
// by exact payload bytes read sequentially in bounded chunks, computing SHA-256 on the fly
// and rejecting truncation, trailing bytes, or digest mismatch before returning io.EOF.
type streamingCanonicalBlobReader struct {
	ctx        context.Context
	expected   model.BlobID
	declared   uint64
	remaining  uint64
	src        io.ReadCloser
	header     [22]byte
	hdrOffset  int
	digest     hash.Hash
	probeExtra bool
	eofDone    bool
	terminal   error
	closed     bool
}

func newStreamingCanonicalBlobReader(ctx context.Context, expected model.BlobID, declared uint64, src io.ReadCloser) *streamingCanonicalBlobReader {
	var hdr [22]byte
	copy(hdr[:11], "CANOPY\x00OBJ\x00")
	binary.BigEndian.PutUint16(hdr[11:13], model.CanonicalVersion)
	hdr[13] = byte(model.BlobKind)
	binary.BigEndian.PutUint64(hdr[14:], declared)

	h := sha256.New()
	h.Write(hdr[:])

	return &streamingCanonicalBlobReader{
		ctx:       ctx,
		expected:  expected,
		declared:  declared,
		remaining: declared,
		src:       src,
		header:    hdr,
		digest:    h,
	}
}

func (r *streamingCanonicalBlobReader) Read(p []byte) (int, error) {
	if r.terminal != nil {
		return 0, r.terminal
	}
	if r.eofDone {
		return 0, io.EOF
	}
	if err := r.ctx.Err(); err != nil {
		r.terminal = err
		return 0, err
	}
	if len(p) == 0 {
		return 0, nil
	}

	if r.hdrOffset < len(r.header) {
		n := copy(p, r.header[r.hdrOffset:])
		r.hdrOffset += n
		if r.hdrOffset == len(r.header) && r.remaining == 0 {
			if err := r.verifyTailAndDigest(); err != nil {
				r.terminal = err
				return 0, err
			}
		}
		return n, nil
	}

	if r.remaining == 0 {
		if err := r.verifyTailAndDigest(); err != nil {
			r.terminal = err
			return 0, err
		}
		r.eofDone = true
		return 0, io.EOF
	}

	want := uint64(len(p))
	if want > streamScratchBytes {
		want = streamScratchBytes
	}
	if want > r.remaining {
		want = r.remaining
	}
	n, err := r.src.Read(p[:int(want)])
	if cancel := r.ctx.Err(); cancel != nil {
		r.terminal = cancel
		return 0, cancel
	}
	if n < 0 || n > int(want) {
		r.terminal = ErrImportCorrupt
		return 0, r.terminal
	}
	if n > 0 {
		r.digest.Write(p[:n])
		r.remaining -= uint64(n)
	}
	if err == io.EOF {
		if r.remaining != 0 {
			r.terminal = errors.Join(ErrImportCorrupt, io.ErrUnexpectedEOF)
			return 0, r.terminal
		}
		if vErr := r.verifyDigest(); vErr != nil {
			r.terminal = vErr
			return 0, vErr
		}
		r.eofDone = true
		return n, io.EOF
	}
	if err != nil {
		r.terminal = errors.Join(ErrImportUnavailable, err)
		return 0, r.terminal
	}
	if r.remaining == 0 {
		if err := r.verifyTailAndDigest(); err != nil {
			r.terminal = err
			return 0, err
		}
		r.eofDone = true
		return n, io.EOF
	}
	return n, nil
}

func (r *streamingCanonicalBlobReader) verifyTailAndDigest() error {
	if !r.probeExtra {
		r.probeExtra = true
		var extra [1]byte
		for idle := 0; ; idle++ {
			n, err := r.src.Read(extra[:])
			if n > 0 {
				return ErrImportCorrupt
			}
			if err == io.EOF {
				break
			}
			if err != nil {
				return errors.Join(ErrImportCorrupt, err)
			}
			if idle >= 16 {
				return errors.Join(ErrImportCorrupt, io.ErrNoProgress)
			}
		}
	}
	return r.verifyDigest()
}

func (r *streamingCanonicalBlobReader) verifyDigest() error {
	var got [32]byte
	copy(got[:], r.digest.Sum(nil))
	if got != r.expected.TypedID().Digest() {
		return ErrImportCorrupt
	}
	return nil
}

func (r *streamingCanonicalBlobReader) Close() error {
	if r.closed {
		return nil
	}
	r.closed = true
	if r.src != nil {
		return r.src.Close()
	}
	return nil
}

// ImportFromGitStream consumes a bounded *GitStream record by record, staging blobs
// via streaming readers and enqueueing commits out-of-order/with merge parents
// into the causal ImportScheduler, then Drains once `done`+EOF is observed.
// Truncated or malformed streams never mark dangling commits acknowledged.
func ImportFromGitStream(
	ctx context.Context,
	scope metadata.Scope,
	stream *GitStream,
	algo SourceHashAlgorithm,
	scheduler *ImportScheduler,
) error {
	if ctx == nil || stream == nil || scheduler == nil {
		return ErrImportInvalid
	}
	if _, err := oidLength(algo); err != nil {
		return ErrImportInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	marks := make(map[string]stagedGitObject)
	var sawFeature, sawDone bool
	var markCap = scheduler.limits.MaxQueuedCommits * 4
	if markCap < scheduler.limits.MaxQueuedCommits {
		markCap = scheduler.limits.MaxQueuedCommits
	}

	for {
		rec, err := stream.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return classifyGitStreamErr(err)
		}
		switch rec.Kind {
		case "feature":
			sawFeature = true
		case "done":
			sawDone = true
		case "blob":
			payload := rec.Raw[rec.Data.Start:rec.Data.End]
			if uint64(len(payload)) > scheduler.limits.MaxBlobBytes {
				return ErrImportLimit
			}
			rawGit, err := BuildGitLooseObject(SourceKindBlob, payload)
			if err != nil {
				return err
			}
			oid, blobID, err := VerifyGitObjectRaw(ctx, SourceKindBlob, algo, rawGit)
			if err != nil {
				return err
			}
			// Also compute canonical v1 BlobID over raw payload (not loose git wrapper) and
			// stream-upload immediately without retaining raw payload bytes in marks!
			canonID, err := model.HashBlob(ctx, uint64(len(payload)), bytes.NewReader(payload))
			if err != nil {
				return errors.Join(ErrImportCorrupt, err)
			}
			_ = blobID
			if err := scheduler.authorize(ctx, scope, ImportOpUploadBlob); err != nil {
				return err
			}
			mutKey := "imp-blob-" + hex.EncodeToString(scope.Repository[:]) + "-" + hex.EncodeToString(oid)
			frame := newStreamingCanonicalBlobReader(ctx, canonID, uint64(len(payload)), io.NopCloser(bytes.NewReader(payload)))
			upErr := scheduler.blobs.UploadBlob(ctx, scope, canonID, uint64(len(payload)), frame, mutKey)
			clErr := frame.Close()
			if upErr != nil {
				return classifyImportErr(upErr, ErrImportUnavailable)
			}
			if clErr != nil {
				return classifyImportErr(clErr, ErrImportUnavailable)
			}

			src := SourceObjectRef{System: SourceSystemGit, Kind: SourceKindBlob, Algorithm: algo, OID: oid}
			if orig, hasOrig := findGitHeader(rec.Headers, "original-oid"); hasOrig {
				claimOID, err := ParseGitOIDHex(algo, string(rec.Raw[orig.Start:orig.End]))
				if err != nil {
					return err
				}
				if !bytes.Equal(claimOID, oid) {
					return ErrImportCorrupt
				}
			}
			idCopy := canonID
			if len(marks) >= markCap {
				return ErrImportLimit
			}
			if m, hasMark := findGitHeader(rec.Headers, "mark"); hasMark {
				mk := string(rec.Raw[m.Start:m.End])
				if _, dupMark := marks[mk]; dupMark {
					return ErrImportConflict
				}
				marks[mk] = stagedGitObject{source: src, blobID: &idCopy}
			}
			marks["oid:"+hex.EncodeToString(oid)] = stagedGitObject{source: src, blobID: &idCopy}
		case "commit":
			task, markVal, err := buildCommitTaskFromGitRecord(ctx, scope, rec, algo, marks)
			if err != nil {
				return err
			}
			if err := scheduler.EnqueueCommit(ctx, task); err != nil {
				return err
			}
			if len(marks) >= markCap {
				return ErrImportLimit
			}
			if markVal != "" {
				if _, dupMark := marks[markVal]; dupMark {
					return ErrImportConflict
				}
				marks[markVal] = stagedGitObject{source: task.Source}
			}
			marks["oid:"+hex.EncodeToString(task.Source.OID)] = stagedGitObject{source: task.Source}
		case "reset":
			// Reset headers do not publish native refs here.
		default:
			return ErrImportInvalid
		}
	}

	if !sawFeature || !sawDone {
		return ErrImportCorrupt
	}
	return scheduler.Drain(ctx)
}

type stagedGitObject struct {
	source SourceObjectRef
	blobID *model.BlobID
}

func buildCommitTaskFromGitRecord(
	ctx context.Context,
	scope metadata.Scope,
	rec GitRecord,
	algo SourceHashAlgorithm,
	marks map[string]stagedGitObject,
) (ImportCommitTask, string, error) {
	commHdr, ok := findGitHeader(rec.Headers, "committer")
	if !ok {
		return ImportCommitTask{}, "", ErrImportInvalid
	}
	commMeta, err := parseGitIdentityMetadata(rec.Raw[commHdr.Start:commHdr.End])
	if err != nil {
		return ImportCommitTask{}, "", err
	}
	authorMeta := commMeta
	if authHdr, hasAuth := findGitHeader(rec.Headers, "author"); hasAuth {
		authorMeta, err = parseGitIdentityMetadata(rec.Raw[authHdr.Start:authHdr.End])
		if err != nil {
			return ImportCommitTask{}, "", err
		}
	}

	var encBytes []byte
	if encHdr, hasEnc := findGitHeader(rec.Headers, "encoding"); hasEnc {
		encBytes = bytes.Clone(rec.Raw[encHdr.Start:encHdr.End])
	}
	msgBytes := bytes.Clone(rec.Raw[rec.Data.Start:rec.Data.End])

	var parents []SourceObjectRef
	for _, h := range rec.Headers {
		if h.Name != "from" && h.Name != "merge" {
			continue
		}
		refToken := string(rec.Raw[h.Value.Start:h.Value.End])
		pSrc, err := resolveGitRefToken(algo, refToken, marks)
		if err != nil {
			return ImportCommitTask{}, "", err
		}
		parents = append(parents, pSrc)
	}

	files := make([]ImportFileSpec, 0, len(rec.Files))
	for _, fc := range rec.Files {
		switch fc.Kind {
		case "D":
			p, err := model.NewPath(fc.Path)
			if err != nil {
				return ImportCommitTask{}, "", errors.Join(ErrImportInvalid, err)
			}
			files = append(files, ImportFileSpec{Path: p, Tag: model.Delete})
		case "M":
			p, err := model.NewPath(fc.Path)
			if err != nil {
				return ImportCommitTask{}, "", errors.Join(ErrImportInvalid, err)
			}
			modeBytes := rec.Raw[fc.Mode.Start:fc.Mode.End]
			var tag model.OperationTag
			switch string(modeBytes) {
			case "100644":
				tag = model.SetRegular
			case "100755":
				tag = model.SetExecutable
			case "120000":
				tag = model.SetSymlink
			default:
				return ImportCommitTask{}, "", ErrImportInvalid
			}
			refToken := string(rec.Raw[fc.Ref.Start:fc.Ref.End])
			bID, ok := lookupStagedBlob(algo, refToken, marks)
			if !ok {
				return ImportCommitTask{}, "", ErrImportCorrupt
			}
			files = append(files, ImportFileSpec{Path: p, Tag: tag, BlobID: bID})
		default:
			// deleteall is not representable as static path list without base tree inspection.
			return ImportCommitTask{}, "", ErrImportInvalid
		}
	}
	sort.Slice(files, func(i, j int) bool {
		return files[i].Path.Compare(files[j].Path) < 0
	})

	var srcOID []byte
	if origHdr, hasOrig := findGitHeader(rec.Headers, "original-oid"); hasOrig {
		srcOID, err = ParseGitOIDHex(algo, string(rec.Raw[origHdr.Start:origHdr.End]))
		if err != nil {
			return ImportCommitTask{}, "", err
		}
	} else {
		rawGit, err := BuildGitLooseObject(SourceKindCommit, rec.Raw)
		if err != nil {
			return ImportCommitTask{}, "", err
		}
		srcOID, _, err = VerifyGitObjectRaw(ctx, SourceKindCommit, algo, rawGit)
		if err != nil {
			return ImportCommitTask{}, "", err
		}
	}

	rawCommitGit, err := BuildGitLooseObject(SourceKindCommit, rec.Raw)
	if err != nil {
		return ImportCommitTask{}, "", err
	}
	_, rawBlobID, err := VerifyGitObjectRaw(ctx, SourceKindCommit, algo, rawCommitGit)
	if err != nil {
		return ImportCommitTask{}, "", err
	}

	markVal := ""
	if mHdr, hasMark := findGitHeader(rec.Headers, "mark"); hasMark {
		markVal = string(rec.Raw[mHdr.Start:mHdr.End])
	}

	srcRef := SourceObjectRef{
		System:    SourceSystemGit,
		Kind:      SourceKindCommit,
		Algorithm: algo,
		OID:       srcOID,
	}
	task := ImportCommitTask{
		Scope:         scope,
		Source:        srcRef,
		Parents:       parents,
		Author:        authorMeta,
		Committer:     &commMeta,
		Message:       msgBytes,
		Encoding:      encBytes,
		Files:         files,
		RawSourceBlob: &rawBlobID,
	}
	return task, markVal, nil
}

func resolveGitRefToken(algo SourceHashAlgorithm, token string, marks map[string]stagedGitObject) (SourceObjectRef, error) {
	if len(token) > 0 && token[0] == ':' {
		if st, ok := marks[token]; ok && st.source.Kind == SourceKindCommit {
			return st.source.Clone(), nil
		}
		return SourceObjectRef{}, ErrImportMissingParent
	}
	oid, err := ParseGitOIDHex(algo, token)
	if err != nil {
		return SourceObjectRef{}, err
	}
	return SourceObjectRef{
		System:    SourceSystemGit,
		Kind:      SourceKindCommit,
		Algorithm: algo,
		OID:       oid,
	}, nil
}

func lookupStagedBlob(algo SourceHashAlgorithm, token string, marks map[string]stagedGitObject) (*model.BlobID, bool) {
	if len(token) > 0 && token[0] == ':' {
		st, ok := marks[token]
		if !ok || st.source.Kind != SourceKindBlob || st.blobID == nil {
			return nil, false
		}
		cp := *st.blobID
		return &cp, true
	}
	oid, err := ParseGitOIDHex(algo, token)
	if err != nil {
		return nil, false
	}
	st, ok := marks["oid:"+hex.EncodeToString(oid)]
	if !ok || st.source.Kind != SourceKindBlob || st.blobID == nil {
		return nil, false
	}
	cp := *st.blobID
	return &cp, true
}

func findGitHeader(headers []GitHeader, name string) (GitSpan, bool) {
	for _, h := range headers {
		if h.Name == name {
			return h.Value, true
		}
	}
	return GitSpan{}, false
}

func parseGitIdentityMetadata(raw []byte) (model.Metadata, error) {
	// Format validated by git_stream.go: "<identity> <sec> <+/-HHMM>".
	lastSp := bytes.LastIndexByte(raw, ' ')
	if lastSp <= 0 {
		return model.Metadata{}, ErrImportInvalid
	}
	tzRaw := raw[lastSp+1:]
	rest := raw[:lastSp]
	secSp := bytes.LastIndexByte(rest, ' ')
	if secSp < 0 {
		return model.Metadata{}, ErrImportInvalid
	}
	ident := rest[:secSp]
	secRaw := rest[secSp+1:]
	secVal, err := parseSignedInt64(secRaw)
	if err != nil {
		return model.Metadata{}, ErrImportInvalid
	}
	if len(tzRaw) != 5 || (tzRaw[0] != '+' && tzRaw[0] != '-') {
		return model.Metadata{}, ErrImportInvalid
	}
	hh := int(tzRaw[1]-'0')*10 + int(tzRaw[2]-'0')
	mm := int(tzRaw[3]-'0')*10 + int(tzRaw[4]-'0')
	offset := int16(hh*60 + mm)
	if tzRaw[0] == '-' {
		offset = -offset
	}
	m, err := model.NewMetadata(ident, secVal, offset)
	if err != nil {
		return model.Metadata{}, errors.Join(ErrImportInvalid, err)
	}
	return m, nil
}

func parseSignedInt64(raw []byte) (int64, error) {
	if len(raw) == 0 {
		return 0, ErrImportInvalid
	}
	var out int64
	start := 0
	neg := false
	if raw[0] == '-' {
		neg = true
		start = 1
	} else if raw[0] == '+' {
		start = 1
	}
	if start >= len(raw) {
		return 0, ErrImportInvalid
	}
	for _, b := range raw[start:] {
		if b < '0' || b > '9' {
			return 0, ErrImportInvalid
		}
		d := int64(b - '0')
		if out > (math.MaxInt64-d)/10 {
			return 0, ErrImportLimit
		}
		out = out*10 + d
	}
	if neg {
		return -out, nil
	}
	return out, nil
}

func classifyGitStreamErr(err error) error {
	var diag *GitDiagnostic
	if errors.As(err, &diag) {
		if diag.Code == "cancelled" {
			if diag.Cause != nil {
				return diag.Cause
			}
			return context.Canceled
		}
		if diag.Code == "limit" {
			return errors.Join(ErrImportLimit, err)
		}
		return errors.Join(ErrImportCorrupt, err)
	}
	return classifyImportErr(err, ErrImportCorrupt)
}

func (s *ImportScheduler) authorize(ctx context.Context, scope metadata.Scope, op ImportOperation) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.auth.AuthorizeImport(ctx, scope, op); err != nil {
		if cancel := ctx.Err(); cancel != nil {
			return cancel
		}
		return errors.Join(ErrImportUnauthorized, err)
	}
	return nil
}

func (s *ImportScheduler) acknowledgedParentsMatchLocked(repo [16]byte, parents []SourceObjectRef, ackParents []model.ChangesetID) bool {
	if len(parents) != len(ackParents) {
		return false
	}
	for i, p := range parents {
		pNode, ok := s.nodes[sourceKey(repo, p)]
		if ok && pNode.state == nodeAcknowledged && pNode.ack.NativeID != ackParents[i] {
			return false
		}
	}
	return true
}

func (s *ImportScheduler) classifyBlockedLocked() error {
	if s.firstErr != nil {
		return s.firstErr
	}
	// Iterative DFS cycle detection over unresolved parent edges (safe at <= 100,000 nodes).
	const (
		stateUnvisited uint8 = 0
		stateVisiting  uint8 = 1
		stateVisited   uint8 = 2
	)
	color := make(map[string]uint8)
	type frame struct {
		node *importNode
		pks  []string
		idx  int
	}
	for _, start := range s.nodes {
		if start.state != nodePending || color[start.key] != stateUnvisited {
			continue
		}
		stack := []frame{{node: start, pks: start.parentKeys}}
		color[start.key] = stateVisiting
		for len(stack) > 0 {
			top := &stack[len(stack)-1]
			if top.idx >= len(top.pks) {
				color[top.node.key] = stateVisited
				stack = stack[:len(stack)-1]
				continue
			}
			pk := top.pks[top.idx]
			top.idx++
			if _, unresolved := top.node.unresolved[pk]; !unresolved {
				continue
			}
			pNode, ok := s.nodes[pk]
			if !ok || pNode.state == nodeAcknowledged {
				continue
			}
			switch color[pNode.key] {
			case stateVisiting:
				return ErrImportCycle
			case stateUnvisited:
				color[pNode.key] = stateVisiting
				stack = append(stack, frame{node: pNode, pks: pNode.parentKeys})
			}
		}
	}
	return ErrImportMissingParent
}

func reachesAny(starts []*importNode, targets []string) bool {
	targetSet := make(map[string]struct{}, len(targets))
	for _, t := range targets {
		targetSet[t] = struct{}{}
	}
	visited := make(map[string]struct{})
	queue := append([]*importNode(nil), starts...)
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if _, hit := targetSet[cur.key]; hit {
			return true
		}
		if _, seen := visited[cur.key]; seen {
			continue
		}
		visited[cur.key] = struct{}{}
		queue = append(queue, cur.dependents...)
	}
	return false
}

func removeDependent(parent, target *importNode) {
	for i, d := range parent.dependents {
		if d == target {
			parent.dependents[i] = parent.dependents[len(parent.dependents)-1]
			parent.dependents = parent.dependents[:len(parent.dependents)-1]
			return
		}
	}
}

func validateAndCloneTask(task ImportCommitTask, limits ImportLimits) (ImportCommitTask, error) {
	if task.Scope.Principal == "" || task.Scope.Session == "" {
		return ImportCommitTask{}, ErrImportUnauthorized
	}
	if task.Source.Validate() != nil || task.Source.Kind != SourceKindCommit {
		return ImportCommitTask{}, ErrImportInvalid
	}
	if uint64(len(task.Parents)) > model.MaxParents {
		return ImportCommitTask{}, ErrImportLimit
	}
	if len(task.Files) > limits.MaxBlobsPerCommit || uint64(len(task.Files)) > model.MaxOperations {
		return ImportCommitTask{}, ErrImportLimit
	}
	if uint64(len(task.Message)) > model.MaxMessageBytes || uint64(len(task.Encoding)) > model.MaxEncodingBytes {
		return ImportCommitTask{}, ErrImportLimit
	}

	out := task
	out.Source = task.Source.Clone()
	out.Parents = make([]SourceObjectRef, len(task.Parents))
	seenParents := make(map[string]struct{}, len(task.Parents))
	for i, p := range task.Parents {
		if p.Validate() != nil || p.Kind != SourceKindCommit || p.System != task.Source.System {
			return ImportCommitTask{}, ErrImportInvalid
		}
		pk := sourceKey(task.Scope.Repository, p)
		if _, dup := seenParents[pk]; dup {
			return ImportCommitTask{}, ErrImportConflict
		}
		seenParents[pk] = struct{}{}
		out.Parents[i] = p.Clone()
	}
	out.Message = bytes.Clone(task.Message)
	out.Encoding = cloneOptionalBytes(task.Encoding)
	out.RawSourceBytes = bytes.Clone(task.RawSourceBytes)
	out.Signature = task.Signature.Clone()
	if task.Committer != nil {
		cm := *task.Committer
		out.Committer = &cm
	}
	if task.RawSourceBlob != nil {
		if err := task.RawSourceBlob.Validate(); err != nil {
			return ImportCommitTask{}, ErrImportInvalid
		}
		rb := *task.RawSourceBlob
		out.RawSourceBlob = &rb
	}

	out.Files = make([]ImportFileSpec, len(task.Files))
	for i, f := range task.Files {
		if err := f.Path.Validate(); err != nil {
			return ImportCommitTask{}, ErrImportInvalid
		}
		if i > 0 && task.Files[i-1].Path.Compare(f.Path) >= 0 {
			return ImportCommitTask{}, ErrImportInvalid
		}
		switch f.Tag {
		case model.Delete:
			if f.Blob != nil || f.BlobID != nil {
				return ImportCommitTask{}, ErrImportInvalid
			}
		case model.SetRegular, model.SetExecutable, model.SetSymlink:
			hasStream := f.Blob != nil
			hasPre := f.BlobID != nil
			if hasStream == hasPre {
				return ImportCommitTask{}, ErrImportInvalid
			}
			if hasStream {
				if f.Blob.Open == nil {
					return ImportCommitTask{}, ErrImportInvalid
				}
				if f.Blob.DeclaredSize > limits.MaxBlobBytes {
					return ImportCommitTask{}, ErrImportLimit
				}
				if f.Blob.ExpectedID != nil && f.Blob.ExpectedID.Validate() != nil {
					return ImportCommitTask{}, ErrImportInvalid
				}
			}
			if hasPre {
				if err := f.BlobID.Validate(); err != nil {
					return ImportCommitTask{}, ErrImportInvalid
				}
				cp := *f.BlobID
				f.BlobID = &cp
			}
		default:
			return ImportCommitTask{}, ErrImportInvalid
		}
		out.Files[i] = f
	}

	if out.MutationKey == "" {
		sum := sha256.New()
		sum.Write([]byte("CANOPY\x00IMPORT-MUT\x00"))
		sum.Write(out.Scope.Repository[:])
		sum.Write([]byte(out.Source.System))
		sum.Write([]byte(out.Source.Algorithm))
		sum.Write(out.Source.OID)
		out.MutationKey = "imp-" + hex.EncodeToString(sum.Sum(nil))
	}
	if !validImportMutationKey(out.MutationKey) {
		return ImportCommitTask{}, ErrImportInvalid
	}
	return out, nil
}

func resolveRawSourceBlob(ctx context.Context, task ImportCommitTask) (model.BlobID, error) {
	if task.RawSourceBlob != nil {
		return *task.RawSourceBlob, nil
	}
	if len(task.RawSourceBytes) > 0 {
		_, bid, err := VerifyGitObjectRaw(ctx, task.Source.Kind, task.Source.Algorithm, task.RawSourceBytes)
		if err != nil {
			return model.BlobID{}, err
		}
		return bid, nil
	}
	return model.BlobID{}, ErrImportInvalid
}

func sourceKey(repo [16]byte, src SourceObjectRef) string {
	return hex.EncodeToString(repo[:]) + ":" + src.System + ":" + string(src.Kind) + ":" + string(src.Algorithm) + ":" + hex.EncodeToString(src.OID)
}

func cloneOptionalBytes(b []byte) []byte {
	if b == nil {
		return nil
	}
	return append([]byte{}, b...)
}

func validImportMutationKey(k string) bool {
	return metadata.MaxMutationKeyBytes > 4 && validToken(k, metadata.MaxMutationKeyBytes-4)
}

func classifyImportErr(err error, fallback error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, metadata.ErrOutcomeUnknown), errors.Is(err, ErrImportOutcomeUnknown):
		return errors.Join(ErrImportOutcomeUnknown, err)
	case errors.Is(err, metadata.ErrPermissionDenied), errors.Is(err, metadata.ErrUnauthenticated), errors.Is(err, ErrImportUnauthorized):
		return errors.Join(ErrImportUnauthorized, err)
	case errors.Is(err, metadata.ErrResourceExhausted), errors.Is(err, ErrImportLimit):
		return errors.Join(ErrImportLimit, err)
	case errors.Is(err, metadata.ErrCorruptData), errors.Is(err, ErrImportCorrupt):
		return errors.Join(ErrImportCorrupt, err)
	case errors.Is(err, metadata.ErrConflict), errors.Is(err, ErrImportConflict):
		return errors.Join(ErrImportConflict, err)
	case errors.Is(err, metadata.ErrFailedPrecondition), errors.Is(err, metadata.ErrNotFound), errors.Is(err, ErrImportMissingParent):
		return errors.Join(ErrImportMissingParent, err)
	case errors.Is(err, metadata.ErrInvalidArgument), errors.Is(err, ErrImportInvalid):
		return errors.Join(ErrImportInvalid, err)
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return err
	default:
		return errors.Join(fallback, err)
	}
}

func validateAckRecord(rec AcknowledgedCommit) error {
	if rec.Source.Validate() != nil || rec.Source.Kind != SourceKindCommit ||
		rec.NativeID.Validate() != nil ||
		rec.PublicationID == "" || len(rec.PublicationID) > 4096 ||
		rec.EventID == "" || len(rec.EventID) > 4096 {
		return ErrImportCorrupt
	}
	if uint64(len(rec.ParentIDs)) > model.MaxParents {
		return ErrImportCorrupt
	}
	for _, pid := range rec.ParentIDs {
		if pid.Validate() != nil {
			return ErrImportCorrupt
		}
	}
	return nil
}

func encodeAckRecord(rec AcknowledgedCommit) []byte {
	var b bytes.Buffer
	writeStr := func(s string) {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(s)))
		b.Write(l[:])
		b.WriteString(s)
	}
	b.Write(rec.Repository[:])
	writeStr(rec.Source.System)
	writeStr(string(rec.Source.Kind))
	writeStr(string(rec.Source.Algorithm))
	var oidLen [4]byte
	binary.BigEndian.PutUint32(oidLen[:], uint32(len(rec.Source.OID)))
	b.Write(oidLen[:])
	b.Write(rec.Source.OID)
	rawCS, _ := rec.NativeID.TypedID().MarshalBinary()
	b.Write(rawCS)
	writeStr(string(rec.PublicationID))
	writeStr(string(rec.EventID))
	var pLen [4]byte
	binary.BigEndian.PutUint32(pLen[:], uint32(len(rec.ParentIDs)))
	b.Write(pLen[:])
	for _, pid := range rec.ParentIDs {
		rawP, _ := pid.TypedID().MarshalBinary()
		b.Write(rawP)
	}
	b.Write(rec.TaskDigest[:])
	return b.Bytes()
}

func computeTaskDigest(task ImportCommitTask) [32]byte {
	h := sha256.New()
	h.Write([]byte("CANOPY\x00IMPORT-TASK\x00V1\x00"))
	h.Write(task.Scope.Repository[:])
	var b8 [8]byte
	var b4 [4]byte
	writeStr := func(s string) {
		binary.BigEndian.PutUint32(b4[:], uint32(len(s)))
		h.Write(b4[:])
		h.Write([]byte(s))
	}
	writeBytes := func(raw []byte) {
		binary.BigEndian.PutUint32(b4[:], uint32(len(raw)))
		h.Write(b4[:])
		h.Write(raw)
	}
	writeStr(task.Source.System)
	writeStr(string(task.Source.Kind))
	writeStr(string(task.Source.Algorithm))
	writeBytes(task.Source.OID)

	binary.BigEndian.PutUint32(b4[:], uint32(len(task.Parents)))
	h.Write(b4[:])
	for _, p := range task.Parents {
		writeStr(p.System)
		writeStr(string(p.Algorithm))
		writeBytes(p.OID)
	}

	writeBytes(task.Author.Identity())
	binary.BigEndian.PutUint64(b8[:], uint64(task.Author.UnixSeconds()))
	h.Write(b8[:])
	binary.BigEndian.PutUint16(b8[:2], uint16(task.Author.OffsetMinutes()))
	h.Write(b8[:2])

	if task.Committer == nil {
		h.Write([]byte{0})
	} else {
		h.Write([]byte{1})
		writeBytes(task.Committer.Identity())
		binary.BigEndian.PutUint64(b8[:], uint64(task.Committer.UnixSeconds()))
		h.Write(b8[:])
		binary.BigEndian.PutUint16(b8[:2], uint16(task.Committer.OffsetMinutes()))
		h.Write(b8[:2])
	}

	writeBytes(task.Message)
	if task.Encoding == nil {
		h.Write([]byte{0})
	} else {
		h.Write([]byte{1})
		writeBytes(task.Encoding)
	}

	binary.BigEndian.PutUint32(b4[:], uint32(len(task.Files)))
	h.Write(b4[:])
	for _, f := range task.Files {
		writeBytes(f.Path.Bytes())
		h.Write([]byte{byte(f.Tag)})
		if f.BlobID != nil {
			h.Write([]byte{1})
			rawB, _ := f.BlobID.TypedID().MarshalBinary()
			h.Write(rawB)
		} else if f.Blob != nil {
			h.Write([]byte{2})
			binary.BigEndian.PutUint64(b8[:], f.Blob.DeclaredSize)
			h.Write(b8[:])
			if f.Blob.ExpectedID != nil {
				h.Write([]byte{1})
				rawB, _ := f.Blob.ExpectedID.TypedID().MarshalBinary()
				h.Write(rawB)
			} else {
				h.Write([]byte{0})
			}
		} else {
			h.Write([]byte{0})
		}
	}

	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func decodeAckRecord(raw []byte) (AcknowledgedCommit, error) {
	pos := 0
	readBytes := func(n int) ([]byte, error) {
		if n < 0 || pos+n > len(raw) {
			return nil, ErrImportCorrupt
		}
		out := raw[pos : pos+n]
		pos += n
		return out, nil
	}
	readStr := func(maxLen int) (string, error) {
		lb, err := readBytes(4)
		if err != nil {
			return "", err
		}
		n := binary.BigEndian.Uint32(lb)
		if uint64(n) > uint64(maxLen) {
			return "", ErrImportCorrupt
		}
		b, err := readBytes(int(n))
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	var rec AcknowledgedCommit
	repoB, err := readBytes(16)
	if err != nil {
		return AcknowledgedCommit{}, err
	}
	copy(rec.Repository[:], repoB)
	if rec.Source.System, err = readStr(64); err != nil {
		return AcknowledgedCommit{}, err
	}
	k, err := readStr(32)
	if err != nil {
		return AcknowledgedCommit{}, err
	}
	rec.Source.Kind = SourceObjectKind(k)
	alg, err := readStr(32)
	if err != nil {
		return AcknowledgedCommit{}, err
	}
	rec.Source.Algorithm = SourceHashAlgorithm(alg)
	oidLenB, err := readBytes(4)
	if err != nil {
		return AcknowledgedCommit{}, err
	}
	oidLen := binary.BigEndian.Uint32(oidLenB)
	if oidLen > 64 {
		return AcknowledgedCommit{}, ErrImportCorrupt
	}
	oidB, err := readBytes(int(oidLen))
	if err != nil {
		return AcknowledgedCommit{}, err
	}
	rec.Source.OID = bytes.Clone(oidB)

	csB, err := readBytes(model.TypedIDSize)
	if err != nil {
		return AcknowledgedCommit{}, err
	}
	tid, err := model.ParseTypedID(csB)
	if err != nil {
		return AcknowledgedCommit{}, ErrImportCorrupt
	}
	if rec.NativeID, err = model.NewChangesetID(tid); err != nil {
		return AcknowledgedCommit{}, ErrImportCorrupt
	}

	pubID, err := readStr(4096)
	if err != nil {
		return AcknowledgedCommit{}, err
	}
	evtID, err := readStr(4096)
	if err != nil {
		return AcknowledgedCommit{}, err
	}
	rec.PublicationID = metadata.PublicationID(pubID)
	rec.EventID = metadata.EventID(evtID)

	pcB, err := readBytes(4)
	if err != nil {
		return AcknowledgedCommit{}, err
	}
	pc := binary.BigEndian.Uint32(pcB)
	if uint64(pc) > model.MaxParents {
		return AcknowledgedCommit{}, ErrImportCorrupt
	}
	rec.ParentIDs = make([]model.ChangesetID, pc)
	for i := 0; i < int(pc); i++ {
		pb, err := readBytes(model.TypedIDSize)
		if err != nil {
			return AcknowledgedCommit{}, err
		}
		ptid, err := model.ParseTypedID(pb)
		if err != nil {
			return AcknowledgedCommit{}, ErrImportCorrupt
		}
		if rec.ParentIDs[i], err = model.NewChangesetID(ptid); err != nil {
			return AcknowledgedCommit{}, ErrImportCorrupt
		}
	}
	tdB, err := readBytes(32)
	if err != nil {
		return AcknowledgedCommit{}, err
	}
	copy(rec.TaskDigest[:], tdB)
	if pos != len(raw) {
		return AcknowledgedCommit{}, ErrImportCorrupt
	}
	if err := validateAckRecord(rec); err != nil {
		return AcknowledgedCommit{}, err
	}
	return rec, nil
}

func cloneAck(rec AcknowledgedCommit) AcknowledgedCommit {
	out := rec
	out.Source = rec.Source.Clone()
	out.ParentIDs = append([]model.ChangesetID(nil), rec.ParentIDs...)
	return out
}

func acksEqual(a, b AcknowledgedCommit) bool {
	if a.Repository != b.Repository ||
		a.NativeID != b.NativeID ||
		a.PublicationID != b.PublicationID ||
		a.EventID != b.EventID ||
		a.TaskDigest != b.TaskDigest ||
		a.Source.System != b.Source.System ||
		a.Source.Kind != b.Source.Kind ||
		a.Source.Algorithm != b.Source.Algorithm ||
		!bytes.Equal(a.Source.OID, b.Source.OID) ||
		len(a.ParentIDs) != len(b.ParentIDs) {
		return false
	}
	for i := range a.ParentIDs {
		if a.ParentIDs[i] != b.ParentIDs[i] {
			return false
		}
	}
	return true
}

func importWriteAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

func secureJournalInfo(info os.FileInfo, mode os.FileMode, dir bool) bool {
	if info == nil {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Geteuid()) && info.Mode() == mode && info.IsDir() == dir
}

func importNilDep(v any) bool {
	if v == nil {
		return true
	}
	r := reflect.ValueOf(v)
	switch r.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return r.IsNil()
	}
	return false
}
