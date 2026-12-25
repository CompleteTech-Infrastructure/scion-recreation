// Package virtualfs implements a Linux FUSE lazy metadata virtual workspace
// filesystem backed by Canopy derived directory trees and sparse selections.
//
// Listing, stat, and lookup traverse only required tree pages and never fetch
// file blob payloads. Denied and sparse-excluded paths are omitted from listings
// and normalized to ENOENT on lookup without probing hidden subtrees.
package virtualfs

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	objectsv1 "canopy.local/canopy/api/gen/objects/v1"
	"canopy.local/canopy/internal/derived"
	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/objectrpc"
	"canopy.local/canopy/internal/workspace"
)

const (
	fuseKernelVersion      uint32 = 7
	fuseKernelMinorVersion uint32 = 38
	fuseRootID             uint64 = 1

	fuseMinReadBuffer = 8192
	fuseInHeaderSize  = 40
	fuseOutHeaderSize = 16
	fuseAttrSize      = 88
	fuseEntryOutSize  = 128
	fuseAttrOutSize   = 104
	fuseOpenOutSize   = 16
	fuseStatfsOutSize = 80
	fuseDirentHdrSize = 24
	fuseInitOutSize22 = 24
	fuseInitOutSize38 = 64

	fuseOpLookup      uint32 = 1
	fuseOpForget      uint32 = 2
	fuseOpGetattr     uint32 = 3
	fuseOpSetattr     uint32 = 4
	fuseOpReadlink    uint32 = 5
	fuseOpSymlink     uint32 = 6
	fuseOpMknod       uint32 = 8
	fuseOpMkdir       uint32 = 9
	fuseOpUnlink      uint32 = 10
	fuseOpRmdir       uint32 = 11
	fuseOpRename      uint32 = 12
	fuseOpLink        uint32 = 13
	fuseOpOpen        uint32 = 14
	fuseOpRead        uint32 = 15
	fuseOpWrite       uint32 = 16
	fuseOpStatfs      uint32 = 17
	fuseOpRelease     uint32 = 18
	fuseOpFsync       uint32 = 20
	fuseOpSetxattr    uint32 = 21
	fuseOpGetxattr    uint32 = 22
	fuseOpListxattr   uint32 = 23
	fuseOpRemovexattr uint32 = 24
	fuseOpFlush       uint32 = 25
	fuseOpInit        uint32 = 26
	fuseOpOpendir     uint32 = 27
	fuseOpReaddir     uint32 = 28
	fuseOpReleasedir  uint32 = 29
	fuseOpFsyncdir    uint32 = 30
	fuseOpAccess      uint32 = 34
	fuseOpCreate      uint32 = 35
	fuseOpDestroy     uint32 = 38
	fuseOpBatchForget uint32 = 42
	fuseOpFallocate   uint32 = 43
	fuseOpReaddirplus uint32 = 44
	fuseOpRename2     uint32 = 45

	fuseDoReaddirplus uint32 = 1 << 13
	fuseOpenDirectIO  uint32 = 1 << 0

	posixSIFDIR uint32 = 0o040000
	posixSIFREG uint32 = 0o100000
	posixSIFLNK uint32 = 0o120000

	posixDTDIR uint32 = 4
	posixDTREG uint32 = 8
	posixDTLNK uint32 = 10

	fuseInitMaxWrite uint32 = 131072
	fuseMaxReadSize  uint32 = 131072
)

var (
	ErrInvalidConfig   = errors.New("invalid virtualfs configuration")
	ErrFUSEUnavailable = errors.New("linux FUSE mount unavailable")
	ErrLimitExhausted  = errors.New("virtualfs limit exhausted")
	ErrClosed          = errors.New("virtualfs closed")
	ErrCorrupt         = errors.New("corrupt virtualfs tree or object")
	ErrDenied          = errors.New("virtualfs access denied")
)

// BlobSizeResolver optionally provides known file sizes from metadata without
// fetching blob content. Absence leaves file size as 0 without triggering fetches.
type BlobSizeResolver interface {
	GetBlobSize(ctx context.Context, id model.BlobID) (uint64, bool, error)
}

// FreshnessChecker validates current policy version and lease expiration on each request.
type FreshnessChecker interface {
	CheckFreshness(ctx context.Context, now time.Time) (policyVersion uint64, validUntil time.Time, err error)
}

// MetadataLimits bounds resident inodes, open handles, directory entries, and clock skew.
type MetadataLimits struct {
	MaxInodes      uint64
	MaxOpenDirs    int
	MaxDirEntries  int
	MaxOpenFiles   int
	MaxObjectBytes uint64
	MaxClockError  time.Duration
}

// DefaultMetadataLimits returns bounded defaults for lazy metadata mounts.
func DefaultMetadataLimits() MetadataLimits {
	return MetadataLimits{
		MaxInodes:      65536,
		MaxOpenDirs:    1024,
		MaxDirEntries:  4096,
		MaxOpenFiles:   1024,
		MaxObjectBytes: objectrpc.MaxWholeFrameBytes,
		MaxClockError:  time.Second,
	}
}

func (l MetadataLimits) validate() error {
	if l.MaxInodes == 0 || l.MaxInodes > 1<<20 ||
		l.MaxOpenDirs <= 0 || l.MaxOpenDirs > 65536 ||
		l.MaxDirEntries <= 0 || l.MaxDirEntries > 65536 ||
		l.MaxOpenFiles <= 0 || l.MaxOpenFiles > 65536 ||
		l.MaxObjectBytes == 0 || l.MaxObjectBytes > objectrpc.MaxWholeFrameBytes ||
		l.MaxClockError < 0 || l.MaxClockError > 5*time.Second {
		return ErrInvalidConfig
	}
	return nil
}

// MetadataFSConfig configures a lazy FUSE metadata filesystem.
type MetadataFSConfig struct {
	Root             derived.TreePageID
	Selection        *workspace.SparseSelection
	Trees            derived.TreeCandidateReader
	TreeCache        workspace.TreePageCache
	Authorizer       workspace.PathVisibilityAuthorizer
	BlobSizes        BlobSizeResolver
	Objects          objectrpc.ObjectStore
	AllowContentRead bool
	PreferredCodecs  []objectsv1.StorageCodec
	Freshness        FreshnessChecker
	Clock            func() (time.Time, error)
	MountTime        time.Time
	AllowedUID       uint32
	AllowedGID       uint32
	HasAllowedIDs    bool
	Limits           MetadataLimits
}

// FetchCounters records tree/blob fetches and metadata operations observed by MetadataFS.
type FetchCounters struct {
	TreePagesVisited uint64
	TreePagesCached  uint64
	TreePagesFetched uint64
	TreeBytesFetched uint64
	SubtreesPruned   uint64
	BlobFetches      uint64
	BlobBytesFetched uint64
	DeniedOrExcluded uint64
	LookupOps        uint64
	GetattrOps       uint64
	OpendirOps       uint64
	ReaddirOps       uint64
	ForgetOps        uint64
	OpenOps          uint64
	ReadOps          uint64
}

type inodeEntry struct {
	ino         uint64
	gen         uint64
	hasPath     bool
	path        model.Path
	pathKey     string
	isDir       bool
	tag         byte
	treeID      derived.TreePageID
	blobID      model.BlobID
	size        uint64
	nlookup     uint64
	openHandles int
}

type dirSnapshotEntry struct {
	name    string
	isDir   bool
	tag     byte
	treeID  derived.TreePageID
	blobID  model.BlobID
	size    uint64
	hasPath bool
	path    model.Path
	ino     uint64
	gen     uint64
}

type openDirHandle struct {
	fh            uint64
	dirIno        uint64
	policyVersion uint64
	entries       []dirSnapshotEntry
}

type openFileHandle struct {
	fh            uint64
	ino           uint64
	policyVersion uint64
}

// MetadataFS serves Linux FUSE kernel requests for sparse lazy tree metadata
// without fetching blob content for lookup, stat, or directory enumeration.
type MetadataFS struct {
	cfg        MetadataFSConfig
	allowedUID uint32
	allowedGID uint32
	clock      func() (time.Time, error)
	mountTime  time.Time

	mu        sync.Mutex
	closed    bool
	destroyed bool
	minor     uint32
	nextIno   uint64
	nextGen   uint64
	nextFH    uint64
	inodes    map[uint64]*inodeEntry
	byPath    map[string]*inodeEntry
	openDirs  map[uint64]*openDirHandle
	openFiles map[uint64]*openFileHandle
	counters  FetchCounters
}

// NewMetadataFS validates cfg and returns an initialized lazy metadata filesystem.
func NewMetadataFS(cfg MetadataFSConfig) (*MetadataFS, error) {
	if cfg.Root.Validate() != nil || cfg.Selection == nil {
		return nil, ErrInvalidConfig
	}
	if cfg.Trees == nil && cfg.TreeCache == nil && !cfg.Selection.Empty() && cfg.Root != derived.EmptyTreePageID() {
		return nil, ErrInvalidConfig
	}
	if cfg.Limits == (MetadataLimits{}) {
		cfg.Limits = DefaultMetadataLimits()
	}
	if err := cfg.Limits.validate(); err != nil {
		return nil, ErrInvalidConfig
	}
	clk := cfg.Clock
	if clk == nil {
		clk = func() (time.Time, error) { return time.Now().UTC(), nil }
	}
	mt := cfg.MountTime
	if mt.IsZero() {
		var err error
		mt, err = clk()
		if err != nil {
			return nil, err
		}
	}
	uid := uint32(os.Geteuid())
	gid := uint32(os.Getegid())
	if cfg.HasAllowedIDs {
		uid = cfg.AllowedUID
		gid = cfg.AllowedGID
	}
	fs := &MetadataFS{
		cfg:        cfg,
		allowedUID: uid,
		allowedGID: gid,
		clock:      clk,
		mountTime:  mt,
		nextIno:    2,
		nextGen:    1,
		nextFH:     1,
		inodes:     make(map[uint64]*inodeEntry),
		byPath:     make(map[string]*inodeEntry),
		openDirs:   make(map[uint64]*openDirHandle),
		openFiles:  make(map[uint64]*openFileHandle),
	}
	rootEnt := &inodeEntry{
		ino:     fuseRootID,
		gen:     1,
		hasPath: false,
		isDir:   true,
		tag:     4,
		treeID:  cfg.Root,
		nlookup: 1,
	}
	fs.inodes[fuseRootID] = rootEnt
	return fs, nil
}

// Counters returns a consistent snapshot of observed tree/blob fetch and FUSE op counters.
func (fs *MetadataFS) Counters() FetchCounters {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	return fs.counters
}

// MountedFS represents an active Linux FUSE kernel mount backed by MetadataFS.
type MountedFS struct {
	fs         *MetadataFS
	mountPoint string
	fuseFile   *os.File
	done       chan struct{}
	serveErrMu sync.Mutex
	serveErr   error
	closeOnce  sync.Once
}

// MountPoint returns the mounted host directory path.
func (m *MountedFS) MountPoint() string {
	return m.mountPoint
}

// Counters returns the underlying filesystem's FetchCounters snapshot.
func (m *MountedFS) Counters() FetchCounters {
	return m.fs.Counters()
}

// MountMetadataFS mounts fs at mountPoint via fusermount3 on Linux with nodev,nosuid,ro
// and zero kernel dentry/attribute/page caching.
func MountMetadataFS(ctx context.Context, mountPoint string, fs *MetadataFS) (*MountedFS, error) {
	if ctx == nil || mountPoint == "" || fs == nil {
		return nil, ErrInvalidConfig
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if runtime.GOOS != "linux" {
		return nil, ErrFUSEUnavailable
	}
	info, err := os.Lstat(mountPoint)
	if err != nil {
		return nil, errors.Join(ErrFUSEUnavailable, err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || stat.Uid != uint32(os.Geteuid()) {
		return nil, ErrInvalidConfig
	}

	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return nil, errors.Join(ErrFUSEUnavailable, err)
	}
	syscall.CloseOnExec(fds[0])
	parentSock := os.NewFile(uintptr(fds[0]), "fuse-comm-parent")
	childSock := os.NewFile(uintptr(fds[1]), "fuse-comm-child")
	defer func() {
		_ = parentSock.Close()
		_ = childSock.Close()
	}()

	cmd := exec.CommandContext(ctx, "fusermount3", "-o", "nodev,nosuid,ro,fsname=canopy-vfs", "--", mountPoint)
	cmd.Env = append(os.Environ(), "_FUSE_COMMFD=3")
	cmd.ExtraFiles = []*os.File{childSock}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, errors.Join(ErrFUSEUnavailable, err)
	}
	_ = childSock.Close()

	buf := make([]byte, 1)
	oob := make([]byte, syscall.CmsgSpace(4))
	_, oobn, _, _, recvErr := syscall.Recvmsg(fds[0], buf, oob, 0)
	waitErr := cmd.Wait()
	if waitErr != nil {
		return nil, fmt.Errorf("%w: fusermount3: %v (%s)", ErrFUSEUnavailable, waitErr, strings.TrimSpace(stderr.String()))
	}
	if recvErr != nil {
		return nil, errors.Join(ErrFUSEUnavailable, recvErr)
	}
	scms, err := syscall.ParseSocketControlMessage(oob[:oobn])
	if err != nil || len(scms) == 0 {
		return nil, fmt.Errorf("%w: missing FUSE fd from fusermount3", ErrFUSEUnavailable)
	}
	receivedFDs, err := syscall.ParseUnixRights(&scms[0])
	if err != nil || len(receivedFDs) == 0 {
		return nil, fmt.Errorf("%w: parse FUSE fd failed", ErrFUSEUnavailable)
	}
	fuseFD := receivedFDs[0]
	for _, extra := range receivedFDs[1:] {
		_ = syscall.Close(extra)
	}
	syscall.CloseOnExec(fuseFD)

	m := &MountedFS{
		fs:         fs,
		mountPoint: mountPoint,
		fuseFile:   os.NewFile(uintptr(fuseFD), "/dev/fuse"),
		done:       make(chan struct{}),
	}
	go m.serveLoop()
	return m, nil
}

// Close cleanly unmounts the filesystem with fusermount3 -u and waits for the
// FUSE request loop to drain. Busy mounts return an error without force-detaching.
func (m *MountedFS) Close(ctx context.Context) error {
	if m == nil {
		return nil
	}
	if ctx == nil {
		return ErrInvalidConfig
	}
	var unmountErr error
	m.closeOnce.Do(func() {
		cmd := exec.CommandContext(ctx, "fusermount3", "-u", "--", m.mountPoint)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			unmountErr = fmt.Errorf("fusermount3 -u %s: %w (%s)", m.mountPoint, err, strings.TrimSpace(stderr.String()))
			return
		}
		m.fs.mu.Lock()
		m.fs.closed = true
		m.fs.mu.Unlock()
		_ = m.fuseFile.Close()
		select {
		case <-m.done:
		case <-ctx.Done():
			unmountErr = ctx.Err()
		}
	})
	if unmountErr != nil {
		return unmountErr
	}
	m.serveErrMu.Lock()
	err := m.serveErr
	m.serveErrMu.Unlock()
	return err
}

func (m *MountedFS) serveLoop() {
	defer close(m.done)
	buf := make([]byte, fuseMinReadBuffer+int(fuseMaxReadSize))
	for {
		n, err := m.fuseFile.Read(buf)
		if err != nil {
			if errors.Is(err, os.ErrClosed) || errors.Is(err, io.EOF) || errors.Is(err, syscall.ENODEV) || errors.Is(err, syscall.EBADF) {
				return
			}
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			m.serveErrMu.Lock()
			m.serveErr = err
			m.serveErrMu.Unlock()
			return
		}
		if n < fuseInHeaderSize {
			continue
		}
		reply := m.fs.HandlePacket(context.Background(), buf[:n])
		if len(reply) == 0 {
			continue
		}
		if _, werr := m.fuseFile.Write(reply); werr != nil {
			if errors.Is(werr, os.ErrClosed) || errors.Is(werr, syscall.ENODEV) || errors.Is(werr, syscall.ENOENT) || errors.Is(werr, syscall.EBADF) {
				return
			}
			if errors.Is(werr, syscall.EINTR) {
				continue
			}
			m.serveErrMu.Lock()
			m.serveErr = werr
			m.serveErrMu.Unlock()
			return
		}
	}
}

type fuseInHeader struct {
	len         uint32
	opcode      uint32
	unique      uint64
	nodeID      uint64
	uid         uint32
	gid         uint32
	pid         uint32
	totalExtLen uint16
}

func parseFuseInHeader(pkt []byte) (fuseInHeader, []byte, bool) {
	if len(pkt) < fuseInHeaderSize {
		return fuseInHeader{}, nil, false
	}
	le := binary.LittleEndian
	h := fuseInHeader{
		len:         le.Uint32(pkt[0:4]),
		opcode:      le.Uint32(pkt[4:8]),
		unique:      le.Uint64(pkt[8:16]),
		nodeID:      le.Uint64(pkt[16:24]),
		uid:         le.Uint32(pkt[24:28]),
		gid:         le.Uint32(pkt[28:32]),
		pid:         le.Uint32(pkt[32:36]),
		totalExtLen: le.Uint16(pkt[36:38]),
	}
	if int(h.len) < fuseInHeaderSize || int(h.len) > len(pkt) {
		return fuseInHeader{}, nil, false
	}
	bodyEnd := int(h.len) - int(h.totalExtLen)*8
	if bodyEnd < fuseInHeaderSize {
		return fuseInHeader{}, nil, false
	}
	return h, pkt[fuseInHeaderSize:bodyEnd], true
}

func buildFuseReply(unique uint64, errno syscall.Errno, payload []byte) []byte {
	total := fuseOutHeaderSize + len(payload)
	out := make([]byte, total)
	binary.LittleEndian.PutUint32(out[0:4], uint32(total))
	var errVal int32
	if errno != 0 {
		errVal = -int32(errno)
	}
	binary.LittleEndian.PutUint32(out[4:8], uint32(errVal))
	binary.LittleEndian.PutUint64(out[8:16], unique)
	if len(payload) > 0 {
		copy(out[fuseOutHeaderSize:], payload)
	}
	return out
}

// HandlePacket processes one raw FUSE kernel request packet and returns the
// encoded reply packet (or nil for no-reply requests such as FORGET).
func (fs *MetadataFS) HandlePacket(ctx context.Context, pkt []byte) []byte {
	h, body, ok := parseFuseInHeader(pkt)
	if !ok {
		return nil
	}
	if ctx == nil {
		return buildFuseReply(h.unique, syscall.EINVAL, nil)
	}
	switch h.opcode {
	case fuseOpInit:
		return fs.handleInit(h, body)
	case fuseOpDestroy:
		fs.mu.Lock()
		fs.destroyed = true
		fs.openDirs = make(map[uint64]*openDirHandle)
		fs.openFiles = make(map[uint64]*openFileHandle)
		fs.mu.Unlock()
		return buildFuseReply(h.unique, 0, nil)
	case fuseOpForget:
		fs.handleForget(h, body)
		return nil
	case fuseOpBatchForget:
		fs.handleBatchForget(body)
		return nil
	}

	if err := fs.authorizeCallerAndFreshness(ctx, h.uid); err != nil {
		if h.opcode == fuseOpStatfs {
			return buildFuseReply(h.unique, syscall.EACCES, nil)
		}
		if errors.Is(err, ErrDenied) {
			return buildFuseReply(h.unique, syscall.ENOENT, nil)
		}
		return buildFuseReply(h.unique, syscall.EACCES, nil)
	}

	switch h.opcode {
	case fuseOpLookup:
		return fs.handleLookup(ctx, h, body)
	case fuseOpGetattr:
		return fs.handleGetattr(ctx, h, body)
	case fuseOpOpendir:
		return fs.handleOpendir(ctx, h, body)
	case fuseOpReaddir:
		return fs.handleReaddir(ctx, h, body, false)
	case fuseOpReaddirplus:
		return fs.handleReaddir(ctx, h, body, true)
	case fuseOpReleasedir:
		return fs.handleReleasedir(h, body)
	case fuseOpOpen:
		return fs.handleOpen(ctx, h, body)
	case fuseOpRead:
		return fs.handleRead(ctx, h, body)
	case fuseOpRelease:
		return fs.handleRelease(h, body)
	case fuseOpReadlink:
		return fs.handleReadlink(ctx, h)
	case fuseOpAccess:
		return fs.handleAccess(ctx, h, body)
	case fuseOpStatfs:
		return fs.handleStatfs(h)
	case fuseOpGetxattr, fuseOpListxattr:
		return buildFuseReply(h.unique, syscall.EOPNOTSUPP, nil)
	case fuseOpSetattr, fuseOpSetxattr, fuseOpRemovexattr, fuseOpSymlink,
		fuseOpMknod, fuseOpMkdir, fuseOpUnlink, fuseOpRmdir, fuseOpRename,
		fuseOpRename2, fuseOpLink, fuseOpCreate, fuseOpWrite, fuseOpFallocate,
		fuseOpFlush, fuseOpFsync, fuseOpFsyncdir:
		return buildFuseReply(h.unique, syscall.EROFS, nil)
	default:
		return buildFuseReply(h.unique, syscall.ENOSYS, nil)
	}
}

func (fs *MetadataFS) authorizeCallerAndFreshness(ctx context.Context, uid uint32) error {
	fs.mu.Lock()
	closed := fs.closed || fs.destroyed
	fs.mu.Unlock()
	if closed {
		return ErrClosed
	}
	if uid != fs.allowedUID {
		return ErrDenied
	}
	if fs.cfg.Freshness != nil {
		now, err := fs.clock()
		if err != nil {
			return err
		}
		_, validUntil, err := fs.cfg.Freshness.CheckFreshness(ctx, now)
		if err != nil {
			return ErrDenied
		}
		if !now.Add(fs.cfg.Limits.MaxClockError).Before(validUntil) {
			return ErrDenied
		}
	}
	return nil
}

func (fs *MetadataFS) currentPolicyVersion(ctx context.Context) (uint64, error) {
	if fs.cfg.Freshness == nil {
		return 0, nil
	}
	now, err := fs.clock()
	if err != nil {
		return 0, err
	}
	ver, validUntil, err := fs.cfg.Freshness.CheckFreshness(ctx, now)
	if err != nil || !now.Add(fs.cfg.Limits.MaxClockError).Before(validUntil) {
		return 0, ErrDenied
	}
	return ver, nil
}

func (fs *MetadataFS) handleInit(h fuseInHeader, body []byte) []byte {
	if len(body) < 16 {
		return buildFuseReply(h.unique, syscall.EINVAL, nil)
	}
	le := binary.LittleEndian
	inMajor := le.Uint32(body[0:4])
	inMinor := le.Uint32(body[4:8])
	inFlags := le.Uint32(body[12:16])

	if inMajor > fuseKernelVersion {
		var resp [8]byte
		le.PutUint32(resp[0:4], fuseKernelVersion)
		le.PutUint32(resp[4:8], fuseKernelMinorVersion)
		return buildFuseReply(h.unique, 0, resp[:])
	}
	if inMajor < fuseKernelVersion {
		return buildFuseReply(h.unique, syscall.EPROTO, nil)
	}
	minor := inMinor
	if minor > fuseKernelMinorVersion {
		minor = fuseKernelMinorVersion
	}

	fs.mu.Lock()
	fs.minor = minor
	fs.mu.Unlock()

	var outFlags uint32
	if inFlags&fuseDoReaddirplus != 0 {
		outFlags |= fuseDoReaddirplus
	}
	outSize := fuseInitOutSize38
	if minor < 23 {
		outSize = fuseInitOutSize22
	}
	resp := make([]byte, outSize)
	le.PutUint32(resp[0:4], fuseKernelVersion)
	le.PutUint32(resp[4:8], minor)
	le.PutUint32(resp[8:12], 0) // max_readahead = 0 (no speculative content caching)
	le.PutUint32(resp[12:16], outFlags)
	le.PutUint16(resp[16:18], 16)               // max_background
	le.PutUint16(resp[18:20], 12)               // congestion_threshold
	le.PutUint32(resp[20:24], fuseInitMaxWrite) // max_write
	if outSize >= fuseInitOutSize38 {
		le.PutUint32(resp[24:28], 1)  // time_gran = 1ns
		le.PutUint16(resp[28:30], 32) // max_pages
	}
	return buildFuseReply(h.unique, 0, resp)
}

func (fs *MetadataFS) handleForget(h fuseInHeader, body []byte) {
	if len(body) < 8 || h.nodeID == fuseRootID {
		return
	}
	nlookup := binary.LittleEndian.Uint64(body[0:8])
	fs.mu.Lock()
	defer fs.mu.Unlock()
	fs.counters.ForgetOps++
	fs.forgetNodeLocked(h.nodeID, nlookup)
}

func (fs *MetadataFS) handleBatchForget(body []byte) {
	if len(body) < 8 {
		return
	}
	count := int(binary.LittleEndian.Uint32(body[0:4]))
	if count < 0 || len(body) < 8+count*16 {
		return
	}
	fs.mu.Lock()
	defer fs.mu.Unlock()
	for i := 0; i < count; i++ {
		off := 8 + i*16
		nodeID := binary.LittleEndian.Uint64(body[off : off+8])
		nlookup := binary.LittleEndian.Uint64(body[off+8 : off+16])
		fs.counters.ForgetOps++
		fs.forgetNodeLocked(nodeID, nlookup)
	}
}

func (fs *MetadataFS) forgetNodeLocked(nodeID, nlookup uint64) {
	if nodeID == fuseRootID {
		return
	}
	ent, ok := fs.inodes[nodeID]
	if !ok {
		return
	}
	if nlookup >= ent.nlookup {
		ent.nlookup = 0
	} else {
		ent.nlookup -= nlookup
	}
	if ent.nlookup == 0 && ent.openHandles == 0 {
		delete(fs.inodes, nodeID)
		if ent.hasPath {
			delete(fs.byPath, ent.pathKey)
		}
	}
}

func (fs *MetadataFS) handleLookup(ctx context.Context, h fuseInHeader, body []byte) []byte {
	fs.mu.Lock()
	fs.counters.LookupOps++
	parent, ok := fs.inodes[h.nodeID]
	if !ok || !parent.isDir {
		fs.mu.Unlock()
		return buildFuseReply(h.unique, syscall.ENOENT, nil)
	}
	parentPath := parent.path
	parentHasPath := parent.hasPath
	parentTree := parent.treeID
	fs.mu.Unlock()

	nameBytes := bytes.TrimSuffix(body, []byte{0})
	if len(nameBytes) == 0 || uint64(len(nameBytes)) > model.MaxPathBytes || bytes.IndexByte(nameBytes, 0) >= 0 || bytes.IndexByte(nameBytes, '/') >= 0 ||
		bytes.Equal(nameBytes, []byte(".")) || bytes.Equal(nameBytes, []byte("..")) {
		return buildFuseReply(h.unique, syscall.ENOENT, nil)
	}

	childPath, err := joinChildPath(parentHasPath, parentPath, nameBytes)
	if err != nil {
		return buildFuseReply(h.unique, syscall.ENOENT, nil)
	}

	// Prune sparse-excluded paths BEFORE probing any tree pages.
	if !fs.cfg.Selection.MayContain(childPath) {
		fs.mu.Lock()
		fs.counters.SubtreesPruned++
		fs.counters.DeniedOrExcluded++
		fs.mu.Unlock()
		return buildFuseReply(h.unique, syscall.ENOENT, nil)
	}

	if parentHasPath && fs.cfg.Authorizer != nil {
		allowed, aerr := fs.cfg.Authorizer.AuthorizePath(ctx, parentPath, true)
		if aerr != nil || !allowed {
			fs.mu.Lock()
			fs.counters.DeniedOrExcluded++
			fs.mu.Unlock()
			return buildFuseReply(h.unique, syscall.ENOENT, nil)
		}
	}

	var dirPrefix []byte
	if parentHasPath {
		dirPrefix = parentPath.Bytes()
	}
	tag, childTree, childBlob, found, err := fs.lookupRadixChild(ctx, dirPrefix, parentTree, nameBytes)
	if err != nil {
		return buildFuseReply(h.unique, mapVFSFUSEErrno(err), nil)
	}
	if !found {
		return buildFuseReply(h.unique, syscall.ENOENT, nil)
	}

	if tag == 4 {
		if !fs.cfg.Selection.MayContain(childPath) {
			fs.mu.Lock()
			fs.counters.SubtreesPruned++
			fs.counters.DeniedOrExcluded++
			fs.mu.Unlock()
			return buildFuseReply(h.unique, syscall.ENOENT, nil)
		}
		if fs.cfg.Authorizer != nil {
			allowed, aerr := fs.cfg.Authorizer.AuthorizePath(ctx, childPath, true)
			if aerr != nil || !allowed {
				fs.mu.Lock()
				fs.counters.DeniedOrExcluded++
				fs.mu.Unlock()
				return buildFuseReply(h.unique, syscall.ENOENT, nil)
			}
		}
	} else {
		if !fs.cfg.Selection.Selects(childPath) {
			fs.mu.Lock()
			fs.counters.DeniedOrExcluded++
			fs.mu.Unlock()
			return buildFuseReply(h.unique, syscall.ENOENT, nil)
		}
		if fs.cfg.Authorizer != nil {
			allowed, aerr := fs.cfg.Authorizer.AuthorizePath(ctx, childPath, false)
			if aerr != nil || !allowed {
				fs.mu.Lock()
				fs.counters.DeniedOrExcluded++
				fs.mu.Unlock()
				return buildFuseReply(h.unique, syscall.ENOENT, nil)
			}
		}
	}

	var size uint64
	if tag != 4 && fs.cfg.BlobSizes != nil {
		if sz, ok, serr := fs.cfg.BlobSizes.GetBlobSize(ctx, childBlob); serr != nil {
			return buildFuseReply(h.unique, syscall.EIO, nil)
		} else if ok {
			size = sz
		}
	}

	ent, err := fs.getOrAllocInode(childPath, tag, childTree, childBlob, size, 1)
	if err != nil {
		return buildFuseReply(h.unique, syscall.ENOSPC, nil)
	}
	payload := make([]byte, fuseEntryOutSize)
	fs.encodeEntryOut(payload, ent)
	return buildFuseReply(h.unique, 0, payload)
}

func (fs *MetadataFS) handleGetattr(ctx context.Context, h fuseInHeader, _ []byte) []byte {
	fs.mu.Lock()
	fs.counters.GetattrOps++
	ent, ok := fs.inodes[h.nodeID]
	if !ok {
		fs.mu.Unlock()
		return buildFuseReply(h.unique, syscall.ENOENT, nil)
	}
	snapshot := *ent
	fs.mu.Unlock()

	if snapshot.hasPath {
		if snapshot.isDir {
			if !fs.cfg.Selection.MayContain(snapshot.path) {
				return buildFuseReply(h.unique, syscall.ENOENT, nil)
			}
		} else if !fs.cfg.Selection.Selects(snapshot.path) {
			return buildFuseReply(h.unique, syscall.ENOENT, nil)
		}
		if fs.cfg.Authorizer != nil {
			allowed, err := fs.cfg.Authorizer.AuthorizePath(ctx, snapshot.path, snapshot.isDir)
			if err != nil || !allowed {
				return buildFuseReply(h.unique, syscall.ENOENT, nil)
			}
		}
	}

	payload := make([]byte, fuseAttrOutSize)
	// attr_valid = 0, attr_valid_nsec = 0 (zero attribute cache TTL).
	fs.encodeAttr(payload[16:], snapshot)
	return buildFuseReply(h.unique, 0, payload)
}

func (fs *MetadataFS) handleOpendir(ctx context.Context, h fuseInHeader, _ []byte) []byte {
	fs.mu.Lock()
	fs.counters.OpendirOps++
	ent, ok := fs.inodes[h.nodeID]
	if !ok {
		fs.mu.Unlock()
		return buildFuseReply(h.unique, syscall.ENOENT, nil)
	}
	if !ent.isDir {
		fs.mu.Unlock()
		return buildFuseReply(h.unique, syscall.ENOTDIR, nil)
	}
	dirPath := ent.path
	hasPath := ent.hasPath
	dirTree := ent.treeID
	fs.mu.Unlock()

	if hasPath {
		if !fs.cfg.Selection.MayContain(dirPath) {
			return buildFuseReply(h.unique, syscall.ENOENT, nil)
		}
		if fs.cfg.Authorizer != nil {
			allowed, err := fs.cfg.Authorizer.AuthorizePath(ctx, dirPath, true)
			if err != nil || !allowed {
				fs.mu.Lock()
				fs.counters.DeniedOrExcluded++
				fs.mu.Unlock()
				return buildFuseReply(h.unique, syscall.ENOENT, nil)
			}
		}
	}

	policyVer, err := fs.currentPolicyVersion(ctx)
	if err != nil {
		return buildFuseReply(h.unique, syscall.ENOENT, nil)
	}

	var dirPrefix []byte
	if hasPath {
		dirPrefix = dirPath.Bytes()
	}
	entries, err := fs.listDirEntries(ctx, hasPath, dirPath, dirPrefix, dirTree)
	if err != nil {
		return buildFuseReply(h.unique, mapVFSFUSEErrno(err), nil)
	}

	fs.mu.Lock()
	defer fs.mu.Unlock()
	if len(fs.openDirs) >= fs.cfg.Limits.MaxOpenDirs {
		return buildFuseReply(h.unique, syscall.EMFILE, nil)
	}
	dirEnt, stillExists := fs.inodes[h.nodeID]
	if !stillExists || !dirEnt.isDir {
		return buildFuseReply(h.unique, syscall.ENOENT, nil)
	}
	fh := fs.nextFH
	fs.nextFH++
	dirEnt.openHandles++
	fs.openDirs[fh] = &openDirHandle{
		fh:            fh,
		dirIno:        h.nodeID,
		policyVersion: policyVer,
		entries:       entries,
	}

	var resp [fuseOpenOutSize]byte
	binary.LittleEndian.PutUint64(resp[0:8], fh)
	binary.LittleEndian.PutUint32(resp[8:12], 0) // do not set FOPEN_CACHE_DIR
	return buildFuseReply(h.unique, 0, resp[:])
}

func (fs *MetadataFS) handleReaddir(ctx context.Context, h fuseInHeader, body []byte, plus bool) []byte {
	if len(body) < 20 {
		return buildFuseReply(h.unique, syscall.EINVAL, nil)
	}
	le := binary.LittleEndian
	fh := le.Uint64(body[0:8])
	offset := le.Uint64(body[8:16])
	size := le.Uint32(body[16:20])
	if size == 0 {
		return buildFuseReply(h.unique, 0, nil)
	}

	policyVer, err := fs.currentPolicyVersion(ctx)
	if err != nil {
		return buildFuseReply(h.unique, syscall.ENOENT, nil)
	}

	fs.mu.Lock()
	fs.counters.ReaddirOps++
	dh, ok := fs.openDirs[fh]
	if !ok || dh.dirIno != h.nodeID {
		fs.mu.Unlock()
		return buildFuseReply(h.unique, syscall.EBADF, nil)
	}
	if dh.policyVersion != policyVer {
		delete(fs.openDirs, fh)
		if dirEnt := fs.inodes[dh.dirIno]; dirEnt != nil && dirEnt.openHandles > 0 {
			dirEnt.openHandles--
		}
		fs.mu.Unlock()
		return buildFuseReply(h.unique, syscall.ESTALE, nil)
	}
	dirEnt := fs.inodes[dh.dirIno]
	if dirEnt == nil {
		fs.mu.Unlock()
		return buildFuseReply(h.unique, syscall.ENOENT, nil)
	}
	snap := dh.entries
	hasPath := dirEnt.hasPath
	dirPath := dirEnt.path
	fs.mu.Unlock()

	if hasPath && fs.cfg.Authorizer != nil {
		allowed, aerr := fs.cfg.Authorizer.AuthorizePath(ctx, dirPath, true)
		if aerr != nil || !allowed {
			return buildFuseReply(h.unique, syscall.ENOENT, nil)
		}
	}

	// Synthetic entries: offset 0 -> "." (off=1), offset 1 -> ".." (off=2), entries[i] -> off=i+3.
	totalCount := 2 + len(snap)
	if int(offset) >= totalCount {
		return buildFuseReply(h.unique, 0, nil)
	}

	var out bytes.Buffer
	for idx := int(offset); idx < totalCount; idx++ {
		nextOff := uint64(idx + 1)
		var name string
		var dtype uint32
		var childIno uint64
		var childEnt inodeEntry
		var hasChildEnt bool
		isDot := idx < 2
		if idx == 0 {
			name = "."
			dtype = posixDTDIR
			childIno = h.nodeID
		} else if idx == 1 {
			name = ".."
			dtype = posixDTDIR
			childIno = fuseRootID
		} else {
			item := snap[idx-2]
			name = item.name
			dtype = direntTypeForTag(item.tag)
			if plus {
				var allocErr error
				childEnt, allocErr = fs.getOrAllocInode(item.path, item.tag, item.treeID, item.blobID, item.size, 0)
				if allocErr != nil {
					if out.Len() > 0 {
						break
					}
					return buildFuseReply(h.unique, syscall.ENOSPC, nil)
				}
				hasChildEnt = true
				childIno = childEnt.ino
			} else {
				childIno = stableSyntheticIno(item.ino)
			}
		}

		var rec []byte
		if plus {
			recLen := (fuseEntryOutSize + fuseDirentHdrSize + len(name) + 7) &^ 7
			if out.Len()+recLen > int(size) {
				break
			}
			rec = make([]byte, recLen)
			if !isDot && hasChildEnt {
				fs.encodeEntryOut(rec[0:fuseEntryOutSize], childEnt)
				fs.bumpLookup(childEnt.ino)
			}
			encodeFuseDirent(rec[fuseEntryOutSize:], childIno, nextOff, dtype, name)
		} else {
			recLen := (fuseDirentHdrSize + len(name) + 7) &^ 7
			if out.Len()+recLen > int(size) {
				break
			}
			rec = make([]byte, recLen)
			encodeFuseDirent(rec, childIno, nextOff, dtype, name)
		}
		out.Write(rec)
	}
	return buildFuseReply(h.unique, 0, out.Bytes())
}

func (fs *MetadataFS) handleReleasedir(h fuseInHeader, body []byte) []byte {
	if len(body) < 8 {
		return buildFuseReply(h.unique, syscall.EINVAL, nil)
	}
	fh := binary.LittleEndian.Uint64(body[0:8])
	fs.mu.Lock()
	defer fs.mu.Unlock()
	dh, ok := fs.openDirs[fh]
	if ok {
		delete(fs.openDirs, fh)
		if ent, exists := fs.inodes[dh.dirIno]; exists && ent.openHandles > 0 {
			ent.openHandles--
			if ent.nlookup == 0 && ent.openHandles == 0 && ent.ino != fuseRootID {
				delete(fs.inodes, ent.ino)
				if ent.hasPath {
					delete(fs.byPath, ent.pathKey)
				}
			}
		}
	}
	return buildFuseReply(h.unique, 0, nil)
}

func (fs *MetadataFS) handleOpen(ctx context.Context, h fuseInHeader, body []byte) []byte {
	if len(body) < 4 {
		return buildFuseReply(h.unique, syscall.EINVAL, nil)
	}
	flags := binary.LittleEndian.Uint32(body[0:4])
	if flags&(syscall.O_WRONLY|syscall.O_RDWR|syscall.O_APPEND|syscall.O_CREAT|syscall.O_TRUNC) != 0 {
		return buildFuseReply(h.unique, syscall.EROFS, nil)
	}

	fs.mu.Lock()
	fs.counters.OpenOps++
	ent, ok := fs.inodes[h.nodeID]
	if !ok {
		fs.mu.Unlock()
		return buildFuseReply(h.unique, syscall.ENOENT, nil)
	}
	if ent.isDir {
		fs.mu.Unlock()
		return buildFuseReply(h.unique, syscall.EISDIR, nil)
	}
	snap := *ent
	fs.mu.Unlock()

	if snap.hasPath {
		if !fs.cfg.Selection.Selects(snap.path) {
			return buildFuseReply(h.unique, syscall.ENOENT, nil)
		}
		if fs.cfg.Authorizer != nil {
			allowed, err := fs.cfg.Authorizer.AuthorizePath(ctx, snap.path, false)
			if err != nil || !allowed {
				return buildFuseReply(h.unique, syscall.ENOENT, nil)
			}
		}
	}

	policyVer, err := fs.currentPolicyVersion(ctx)
	if err != nil {
		return buildFuseReply(h.unique, syscall.ENOENT, nil)
	}

	fs.mu.Lock()
	defer fs.mu.Unlock()
	if len(fs.openFiles) >= fs.cfg.Limits.MaxOpenFiles {
		return buildFuseReply(h.unique, syscall.EMFILE, nil)
	}
	cur, ok := fs.inodes[h.nodeID]
	if !ok {
		return buildFuseReply(h.unique, syscall.ENOENT, nil)
	}
	fh := fs.nextFH
	fs.nextFH++
	cur.openHandles++
	fs.openFiles[fh] = &openFileHandle{
		fh:            fh,
		ino:           h.nodeID,
		policyVersion: policyVer,
	}

	var resp [fuseOpenOutSize]byte
	binary.LittleEndian.PutUint64(resp[0:8], fh)
	binary.LittleEndian.PutUint32(resp[8:12], fuseOpenDirectIO) // disable kernel page cache
	return buildFuseReply(h.unique, 0, resp[:])
}

func (fs *MetadataFS) handleRead(ctx context.Context, h fuseInHeader, body []byte) []byte {
	if len(body) < 20 {
		return buildFuseReply(h.unique, syscall.EINVAL, nil)
	}
	le := binary.LittleEndian
	fh := le.Uint64(body[0:8])
	offset := le.Uint64(body[8:16])
	size := le.Uint32(body[16:20])

	policyVer, err := fs.currentPolicyVersion(ctx)
	if err != nil {
		return buildFuseReply(h.unique, syscall.EACCES, nil)
	}

	fs.mu.Lock()
	fs.counters.ReadOps++
	of, ok := fs.openFiles[fh]
	if !ok || of.ino != h.nodeID {
		fs.mu.Unlock()
		return buildFuseReply(h.unique, syscall.EBADF, nil)
	}
	if of.policyVersion != policyVer {
		fs.mu.Unlock()
		return buildFuseReply(h.unique, syscall.EACCES, nil)
	}
	ent, ok := fs.inodes[h.nodeID]
	if !ok || ent.isDir {
		fs.mu.Unlock()
		return buildFuseReply(h.unique, syscall.ENOENT, nil)
	}
	snap := *ent
	fs.mu.Unlock()

	if snap.hasPath && fs.cfg.Authorizer != nil {
		allowed, aerr := fs.cfg.Authorizer.AuthorizePath(ctx, snap.path, false)
		if aerr != nil || !allowed {
			return buildFuseReply(h.unique, syscall.EACCES, nil)
		}
	}

	if !fs.cfg.AllowContentRead || fs.cfg.Objects == nil {
		return buildFuseReply(h.unique, syscall.EACCES, nil)
	}

	payload, err := fs.fetchBlobPayload(ctx, snap.blobID)
	if err != nil {
		return buildFuseReply(h.unique, mapVFSFUSEErrno(err), nil)
	}
	if offset >= uint64(len(payload)) {
		return buildFuseReply(h.unique, 0, nil)
	}
	end := offset + uint64(size)
	if end > uint64(len(payload)) || end < offset {
		end = uint64(len(payload))
	}
	return buildFuseReply(h.unique, 0, payload[offset:end])
}

func (fs *MetadataFS) handleRelease(h fuseInHeader, body []byte) []byte {
	if len(body) < 8 {
		return buildFuseReply(h.unique, syscall.EINVAL, nil)
	}
	fh := binary.LittleEndian.Uint64(body[0:8])
	fs.mu.Lock()
	defer fs.mu.Unlock()
	of, ok := fs.openFiles[fh]
	if ok {
		delete(fs.openFiles, fh)
		if ent, exists := fs.inodes[of.ino]; exists && ent.openHandles > 0 {
			ent.openHandles--
			if ent.nlookup == 0 && ent.openHandles == 0 && ent.ino != fuseRootID {
				delete(fs.inodes, ent.ino)
				if ent.hasPath {
					delete(fs.byPath, ent.pathKey)
				}
			}
		}
	}
	return buildFuseReply(h.unique, 0, nil)
}

func (fs *MetadataFS) handleReadlink(ctx context.Context, h fuseInHeader) []byte {
	fs.mu.Lock()
	ent, ok := fs.inodes[h.nodeID]
	if !ok {
		fs.mu.Unlock()
		return buildFuseReply(h.unique, syscall.ENOENT, nil)
	}
	if ent.tag != 3 {
		fs.mu.Unlock()
		return buildFuseReply(h.unique, syscall.EINVAL, nil)
	}
	snap := *ent
	fs.mu.Unlock()

	if snap.hasPath && fs.cfg.Authorizer != nil {
		allowed, err := fs.cfg.Authorizer.AuthorizePath(ctx, snap.path, false)
		if err != nil || !allowed {
			return buildFuseReply(h.unique, syscall.ENOENT, nil)
		}
	}
	if !fs.cfg.AllowContentRead || fs.cfg.Objects == nil {
		return buildFuseReply(h.unique, syscall.EACCES, nil)
	}
	payload, err := fs.fetchBlobPayload(ctx, snap.blobID)
	if err != nil {
		return buildFuseReply(h.unique, mapVFSFUSEErrno(err), nil)
	}
	if bytes.IndexByte(payload, 0) >= 0 {
		return buildFuseReply(h.unique, syscall.EIO, nil)
	}
	return buildFuseReply(h.unique, 0, payload)
}

func (fs *MetadataFS) handleAccess(ctx context.Context, h fuseInHeader, body []byte) []byte {
	if len(body) < 4 {
		return buildFuseReply(h.unique, syscall.EINVAL, nil)
	}
	mask := binary.LittleEndian.Uint32(body[0:4])
	if mask&2 != 0 { // W_OK
		return buildFuseReply(h.unique, syscall.EROFS, nil)
	}
	fs.mu.Lock()
	ent, ok := fs.inodes[h.nodeID]
	if !ok {
		fs.mu.Unlock()
		return buildFuseReply(h.unique, syscall.ENOENT, nil)
	}
	snap := *ent
	fs.mu.Unlock()

	if snap.hasPath {
		if snap.isDir && !fs.cfg.Selection.MayContain(snap.path) {
			return buildFuseReply(h.unique, syscall.ENOENT, nil)
		}
		if !snap.isDir && !fs.cfg.Selection.Selects(snap.path) {
			return buildFuseReply(h.unique, syscall.ENOENT, nil)
		}
		if fs.cfg.Authorizer != nil {
			allowed, err := fs.cfg.Authorizer.AuthorizePath(ctx, snap.path, snap.isDir)
			if err != nil || !allowed {
				return buildFuseReply(h.unique, syscall.ENOENT, nil)
			}
		}
	}
	if mask&1 != 0 && !snap.isDir && snap.tag != 2 { // X_OK on non-executable file
		return buildFuseReply(h.unique, syscall.EACCES, nil)
	}
	return buildFuseReply(h.unique, 0, nil)
}

func (fs *MetadataFS) handleStatfs(h fuseInHeader) []byte {
	var resp [fuseStatfsOutSize]byte
	le := binary.LittleEndian
	le.PutUint32(resp[40:44], 4096) // bsize
	le.PutUint32(resp[44:48], 255)  // namelen
	le.PutUint32(resp[48:52], 4096) // frsize
	return buildFuseReply(h.unique, 0, resp[:])
}

func (fs *MetadataFS) loadTreePage(ctx context.Context, id derived.TreePageID) ([]byte, error) {
	fs.mu.Lock()
	fs.counters.TreePagesVisited++
	fs.mu.Unlock()

	if fs.cfg.TreeCache != nil {
		frame, ok, err := fs.cfg.TreeCache.GetTreePage(ctx, id)
		if err != nil {
			return nil, err
		}
		if ok {
			fs.mu.Lock()
			fs.counters.TreePagesCached++
			fs.mu.Unlock()
			return frame, nil
		}
	}
	if fs.cfg.Trees == nil {
		return nil, workspace.ErrFetchMissing
	}
	frame, err := fs.cfg.Trees.GetCandidate(ctx, id)
	if err != nil {
		return nil, err
	}
	if len(frame) > derived.MaxTreePageBytes {
		return nil, ErrCorrupt
	}
	fs.mu.Lock()
	fs.counters.TreePagesFetched++
	fs.counters.TreeBytesFetched += uint64(len(frame))
	fs.mu.Unlock()

	if fs.cfg.TreeCache != nil {
		if err := fs.cfg.TreeCache.PutTreePage(ctx, id, frame); err != nil {
			return nil, err
		}
	}
	return frame, nil
}

func (fs *MetadataFS) lookupRadixChild(ctx context.Context, dirPrefix []byte, dirRoot derived.TreePageID, name []byte) (byte, derived.TreePageID, model.BlobID, bool, error) {
	if dirRoot == derived.EmptyTreePageID() {
		return 0, derived.TreePageID{}, model.BlobID{}, false, nil
	}
	cur := dirRoot
	pos := 0
	for steps := 0; steps <= len(name)+1; steps++ {
		if err := ctx.Err(); err != nil {
			return 0, derived.TreePageID{}, model.BlobID{}, false, err
		}
		frame, err := fs.loadTreePage(ctx, cur)
		if err != nil {
			return 0, derived.TreePageID{}, model.BlobID{}, false, err
		}
		page, err := derived.DecodeTreePageAt(frame, cur, dirPrefix, name[:pos])
		if err != nil {
			return 0, derived.TreePageID{}, model.BlobID{}, false, errors.Join(ErrCorrupt, err)
		}
		if !bytes.HasPrefix(name[pos:], page.Label) {
			return 0, derived.TreePageID{}, model.BlobID{}, false, nil
		}
		pos += len(page.Label)
		if pos == len(name) {
			if page.Tag == 0 {
				return 0, derived.TreePageID{}, model.BlobID{}, false, nil
			}
			return page.Tag, page.Directory, page.Blob, true, nil
		}
		edge := name[pos]
		idx := sort.Search(len(page.Children), func(i int) bool { return page.Children[i].Edge >= edge })
		if idx == len(page.Children) || page.Children[idx].Edge != edge {
			return 0, derived.TreePageID{}, model.BlobID{}, false, nil
		}
		cur = page.Children[idx].ID
		pos++
	}
	return 0, derived.TreePageID{}, model.BlobID{}, false, ErrCorrupt
}

func (fs *MetadataFS) listDirEntries(ctx context.Context, hasDirPath bool, dirPath model.Path, dirPrefix []byte, dirRoot derived.TreePageID) ([]dirSnapshotEntry, error) {
	if fs.cfg.Selection.Empty() || dirRoot == derived.EmptyTreePageID() {
		return nil, nil
	}
	type work struct {
		id         derived.TreePageID
		base       int
		edge       byte
		appendEdge bool
		exit       bool
	}
	stack := []work{{id: dirRoot}}
	active := make(map[derived.TreePageID]bool)
	var compBuf []byte
	var entries []dirSnapshotEntry

	for len(stack) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		w := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if w.exit {
			delete(active, w.id)
			continue
		}
		if active[w.id] {
			return nil, ErrCorrupt
		}
		if w.base > len(compBuf) {
			return nil, ErrCorrupt
		}
		compBuf = compBuf[:w.base]
		if w.appendEdge {
			if uint64(len(compBuf)+1) > model.MaxPathBytes {
				return nil, ErrCorrupt
			}
			compBuf = append(compBuf, w.edge)
		}
		frame, err := fs.loadTreePage(ctx, w.id)
		if err != nil {
			return nil, err
		}
		page, err := derived.DecodeTreePageAt(frame, w.id, dirPrefix, compBuf)
		if err != nil {
			return nil, errors.Join(ErrCorrupt, err)
		}
		if uint64(len(compBuf)+len(page.Label)) > model.MaxPathBytes {
			return nil, ErrCorrupt
		}
		active[w.id] = true
		stack = append(stack, work{id: w.id, exit: true})
		compBuf = append(compBuf, page.Label...)

		if page.Tag != 0 {
			childPath, err := joinChildPath(hasDirPath, dirPath, compBuf)
			if err != nil {
				return nil, ErrCorrupt
			}
			isDir := page.Tag == 4
			selected := false
			if isDir {
				selected = fs.cfg.Selection.MayContain(childPath)
			} else {
				selected = fs.cfg.Selection.Selects(childPath)
			}
			if !selected {
				fs.mu.Lock()
				if isDir {
					fs.counters.SubtreesPruned++
				}
				fs.counters.DeniedOrExcluded++
				fs.mu.Unlock()
			} else {
				allowed := true
				if fs.cfg.Authorizer != nil {
					allowed, err = fs.cfg.Authorizer.AuthorizePath(ctx, childPath, isDir)
					if err != nil {
						return nil, err
					}
				}
				if !allowed {
					fs.mu.Lock()
					if isDir {
						fs.counters.SubtreesPruned++
					}
					fs.counters.DeniedOrExcluded++
					fs.mu.Unlock()
				} else {
					if len(entries) >= fs.cfg.Limits.MaxDirEntries {
						return nil, ErrLimitExhausted
					}
					var sz uint64
					if !isDir && fs.cfg.BlobSizes != nil {
						if s, ok, serr := fs.cfg.BlobSizes.GetBlobSize(ctx, page.Blob); serr != nil {
							return nil, serr
						} else if ok {
							sz = s
						}
					}
					// Snapshot dir entries in canonical order; never descend into page.Directory.
					entries = append(entries, dirSnapshotEntry{
						name:    string(compBuf),
						isDir:   isDir,
						tag:     page.Tag,
						treeID:  page.Directory,
						blobID:  page.Blob,
						size:    sz,
						hasPath: true,
						path:    childPath,
						ino:     uint64(len(entries) + 2),
					})
				}
			}
		}

		for i := len(page.Children) - 1; i >= 0; i-- {
			if len(stack) >= 65536 {
				return nil, ErrLimitExhausted
			}
			stack = append(stack, work{
				id:         page.Children[i].ID,
				base:       len(compBuf),
				edge:       page.Children[i].Edge,
				appendEdge: true,
			})
		}
	}

	sort.Slice(entries, func(i, j int) bool { return entries[i].name < entries[j].name })
	return entries, nil
}

func (fs *MetadataFS) fetchBlobPayload(ctx context.Context, id model.BlobID) ([]byte, error) {
	codecs := fs.cfg.PreferredCodecs
	if len(codecs) == 0 {
		codecs = []objectsv1.StorageCodec{objectsv1.StorageCodec_CODEC_GZIP, objectsv1.StorageCodec_CODEC_RAW}
	}
	stored, err := fs.cfg.Objects.OpenObject(ctx, objectsv1.ObjectKind_RAW_BLOB, id.TypedID(), codecs)
	if err != nil {
		return nil, err
	}
	if stored.Reader != nil {
		defer stored.Reader.Close()
	}
	env := stored.Envelope
	if env == nil || stored.Reader == nil ||
		env.EnvelopeVersion != objectrpc.EnvelopeVersion ||
		env.ObjectKind != objectsv1.ObjectKind_RAW_BLOB ||
		env.LogicalFrameBytes < 22 || env.LogicalFrameBytes > fs.cfg.Limits.MaxObjectBytes ||
		env.EncodedBytes == 0 || env.EncodedBytes > objectrpc.MaxWholeEncodedBytes {
		return nil, ErrCorrupt
	}
	tid := id.TypedID()
	wantTID, err := tid.MarshalBinary()
	if err != nil || env.ObjectId == nil || !bytes.Equal(env.ObjectId.CanonicalTid, wantTID) {
		return nil, ErrCorrupt
	}
	digest := tid.Digest()
	if !bytes.Equal(env.LogicalSha256, digest[:]) {
		return nil, ErrCorrupt
	}
	encoded, err := io.ReadAll(io.LimitReader(stored.Reader, int64(env.EncodedBytes)+1))
	if err != nil {
		return nil, err
	}
	if uint64(len(encoded)) != env.EncodedBytes {
		return nil, ErrCorrupt
	}
	var frame []byte
	switch env.Codec {
	case objectsv1.StorageCodec_CODEC_RAW:
		if env.EncodedBytes != env.LogicalFrameBytes {
			return nil, ErrCorrupt
		}
		frame = encoded
	case objectsv1.StorageCodec_CODEC_GZIP:
		minEncoded := env.LogicalFrameBytes / objectrpc.MaxExpansionRatio
		if env.LogicalFrameBytes%objectrpc.MaxExpansionRatio != 0 {
			minEncoded++
		}
		if env.EncodedBytes < minEncoded {
			return nil, ErrCorrupt
		}
		br := bytes.NewReader(encoded)
		gz, err := gzip.NewReader(br)
		if err != nil {
			return nil, ErrCorrupt
		}
		gz.Multistream(false)
		decoded, decErr := io.ReadAll(io.LimitReader(gz, int64(env.LogicalFrameBytes)+1))
		closeErr := gz.Close()
		if decErr != nil || closeErr != nil || uint64(len(decoded)) != env.LogicalFrameBytes || br.Len() != 0 {
			return nil, ErrCorrupt
		}
		frame = decoded
	default:
		return nil, ErrCorrupt
	}
	if sha256.Sum256(frame) != digest {
		return nil, ErrCorrupt
	}
	var payload bytes.Buffer
	if _, err := model.DecodeBlob(ctx, bytes.NewReader(frame), id, &payload, env.LogicalFrameBytes-22); err != nil {
		return nil, ErrCorrupt
	}
	fs.mu.Lock()
	fs.counters.BlobFetches++
	fs.counters.BlobBytesFetched += uint64(len(frame))
	fs.mu.Unlock()
	return payload.Bytes(), nil
}

func (fs *MetadataFS) getOrAllocInode(p model.Path, tag byte, treeID derived.TreePageID, blobID model.BlobID, size uint64, lookupDelta uint64) (inodeEntry, error) {
	pathKey := string(p.Bytes())
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if ent, ok := fs.byPath[pathKey]; ok && ent.tag == tag && ent.treeID == treeID && ent.blobID == blobID {
		ent.size = size
		ent.nlookup += lookupDelta
		return *ent, nil
	}
	if uint64(len(fs.inodes)) >= fs.cfg.Limits.MaxInodes || fs.nextIno == 0 || fs.nextGen == 0 {
		return inodeEntry{}, ErrLimitExhausted
	}
	ino := fs.nextIno
	gen := fs.nextGen
	fs.nextIno++
	fs.nextGen++
	ent := &inodeEntry{
		ino:     ino,
		gen:     gen,
		hasPath: true,
		path:    p,
		pathKey: pathKey,
		isDir:   tag == 4,
		tag:     tag,
		treeID:  treeID,
		blobID:  blobID,
		size:    size,
		nlookup: lookupDelta,
	}
	fs.inodes[ino] = ent
	fs.byPath[pathKey] = ent
	return *ent, nil
}

func (fs *MetadataFS) bumpLookup(ino uint64) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if ent, ok := fs.inodes[ino]; ok {
		ent.nlookup++
	}
}

func (fs *MetadataFS) encodeEntryOut(dst []byte, ent inodeEntry) {
	le := binary.LittleEndian
	le.PutUint64(dst[0:8], ent.ino)
	le.PutUint64(dst[8:16], ent.gen)
	// Zero entry_valid and attr_valid TTLs (N08).
	fs.encodeAttr(dst[40:40+fuseAttrSize], ent)
}

func (fs *MetadataFS) encodeAttr(dst []byte, ent inodeEntry) {
	le := binary.LittleEndian
	le.PutUint64(dst[0:8], ent.ino)
	var size uint64
	var mode uint32
	var nlink uint32 = 1
	if ent.isDir {
		mode = posixSIFDIR | 0o555
		nlink = 2
	} else {
		size = ent.size
		switch ent.tag {
		case 2:
			mode = posixSIFREG | 0o555
		case 3:
			mode = posixSIFLNK | 0o777
		default:
			mode = posixSIFREG | 0o444
		}
	}
	sec := uint64(fs.mountTime.Unix())
	nsec := uint32(fs.mountTime.Nanosecond())
	le.PutUint64(dst[8:16], size)
	le.PutUint64(dst[16:24], (size+511)/512)
	le.PutUint64(dst[24:32], sec)
	le.PutUint64(dst[32:40], sec)
	le.PutUint64(dst[40:48], sec)
	le.PutUint32(dst[48:52], nsec)
	le.PutUint32(dst[52:56], nsec)
	le.PutUint32(dst[56:60], nsec)
	le.PutUint32(dst[60:64], mode)
	le.PutUint32(dst[64:68], nlink)
	le.PutUint32(dst[68:72], fs.allowedUID)
	le.PutUint32(dst[72:76], fs.allowedGID)
	le.PutUint32(dst[80:84], 4096)
}

func encodeFuseDirent(dst []byte, ino, off uint64, dtype uint32, name string) {
	le := binary.LittleEndian
	le.PutUint64(dst[0:8], ino)
	le.PutUint64(dst[8:16], off)
	le.PutUint32(dst[16:20], uint32(len(name)))
	le.PutUint32(dst[20:24], dtype)
	copy(dst[24:], name)
}

func direntTypeForTag(tag byte) uint32 {
	switch tag {
	case 4:
		return posixDTDIR
	case 3:
		return posixDTLNK
	default:
		return posixDTREG
	}
}

func stableSyntheticIno(n uint64) uint64 {
	if n < 2 {
		return 2
	}
	return n
}

func joinChildPath(hasDir bool, dir model.Path, name []byte) (model.Path, error) {
	if !hasDir {
		return model.NewPath(name)
	}
	db := dir.Bytes()
	buf := make([]byte, 0, len(db)+1+len(name))
	buf = append(buf, db...)
	buf = append(buf, '/')
	buf = append(buf, name...)
	return model.NewPath(buf)
}

func mapVFSFUSEErrno(err error) syscall.Errno {
	switch {
	case err == nil:
		return 0
	case errors.Is(err, ErrDenied), errors.Is(err, workspace.ErrFetchDenied):
		return syscall.ENOENT
	case errors.Is(err, ErrCorrupt), errors.Is(err, derived.ErrTreePage), errors.Is(err, workspace.ErrFetchCorrupt):
		return syscall.EIO
	case errors.Is(err, ErrLimitExhausted):
		return syscall.ENOSPC
	case errors.Is(err, workspace.ErrFetchMissing), errors.Is(err, derived.ErrTreePageMissing), errors.Is(err, objectrpc.ErrObjectNotFound):
		return syscall.ENOENT
	default:
		return syscall.EIO
	}
}
