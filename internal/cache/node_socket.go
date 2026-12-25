//go:build darwin || linux

package cache

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	commonv1 "canopy.local/canopy/api/gen/common/v1"
	objectsv1 "canopy.local/canopy/api/gen/objects/v1"
	"canopy.local/canopy/internal/authz"
	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/objectrpc"
	"canopy.local/canopy/internal/transport"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

const (
	// NodeHandleMetadataKey carries a daemon-bound opaque handle token alongside
	// IdentityMetadataKey and SessionMetadataKey on Unix socket RPCs.
	NodeHandleMetadataKey = "canopy-node-handle-v1-bin"

	DefaultMaxNodeSessions        = 1024
	DefaultMaxNodeHandles         = 4096
	DefaultMaxSessionRequests     = 4096
	DefaultMaxSessionConcurrent   = 8
	DefaultMaxSessionLogicalBytes = uint64(512 << 20)
	DefaultSocketDirMode          = os.FileMode(0700)
	DefaultSocketMode             = os.FileMode(0600)

	maxUnixSocketPathBytes  = 103
	maxNodeHandleTokenBytes = 128
	nodePeerAuthType        = "canopy-node-unix-peercred"
	linuxSOLSocket          = syscall.SOL_SOCKET
	linuxSOPeerCred         = 17
	linuxUcredSize          = 12
	darwinSOLLocal          = 0
	darwinLocalPeerCred     = 1
	darwinLocalPeerPID      = 2
	darwinXucredSize        = 76
	darwinXucredVersion     = 0
)

var (
	// ErrNodeSocketAuth indicates failed OS peer credential, handle, or session binding.
	ErrNodeSocketAuth = errors.New("node socket authentication failed")
)

// PeerCredentials identifies the kernel-verified OS credentials of a Unix socket peer.
type PeerCredentials struct {
	UID    uint32
	GID    uint32
	PID    int32
	HasPID bool
}

// SessionQuota configures bounded per-session concurrency, request, and payload limits.
type SessionQuota struct {
	MaxRequests        uint64
	MaxConcurrent      uint64
	MaxLogicalBytes    uint64
	MaxTrackedSessions int
	MaxTrackedHandles  int
}

// DefaultSessionQuota returns bounded default per-session limits for node sockets.
func DefaultSessionQuota() SessionQuota {
	return SessionQuota{
		MaxRequests:        DefaultMaxSessionRequests,
		MaxConcurrent:      DefaultMaxSessionConcurrent,
		MaxLogicalBytes:    DefaultMaxSessionLogicalBytes,
		MaxTrackedSessions: DefaultMaxNodeSessions,
		MaxTrackedHandles:  DefaultMaxNodeHandles,
	}
}

// SessionStats reports bounded live accounting for one authenticated session.
type SessionStats struct {
	RequestsUsed       uint64
	ActiveRPCs         uint64
	LogicalBytesUsed   uint64
	LogicalBytesPinned uint64
	Revoked            bool
	Disconnected       bool
}

// NodeSocketStats reports bounded connection, session, and rejection counters.
type NodeSocketStats struct {
	ActiveConnections   int
	ActiveSessions      int
	ActiveHandles       int
	RejectedConnections uint64
	RejectedRPCs        uint64
}

// NodeSocketConfig configures an authenticated local Unix domain socket serving
// objectsv1.ObjectService against a private bounded cache Store.
type NodeSocketConfig struct {
	SocketDir            string
	SocketName           string
	SocketDirMode        os.FileMode
	SocketMode           os.FileMode
	AllowedPeerUIDs      []uint32
	RequireSessionHandle bool
	PinSessionToConn     *bool
	PinConnToSession     *bool
	PeerAuthorizer       func(ctx context.Context, peer PeerCredentials, session authz.VerifiedSession) error
	PolicyFreshness      func(ctx context.Context, session authz.VerifiedSession) error
	Quota                SessionQuota
	Clock                func() (time.Time, error)

	Store        *Store
	Upstream     objectrpc.ObjectStore
	ObjectConfig objectrpc.Config
	Authority    objectrpc.AuthorityPort
	Ranges       objectrpc.RangeStore
	Gate         *transport.AdmissionGate
	Verifier     *authz.SessionVerifier

	// peerCredReader overrides kernel socket getsockopt reads in tests only.
	peerCredReader func(net.Conn) (PeerCredentials, error)
}

type nodeSessionContextKey struct{}

type nodeAuthInfo struct {
	server *NodeSocketServer
	conn   *nodeConnState
	peer   PeerCredentials
}

func (a nodeAuthInfo) AuthType() string { return nodePeerAuthType }

// PeerCredentialsFromContext extracts kernel-verified OS peer credentials from an
// admitted node-socket RPC context.
func PeerCredentialsFromContext(ctx context.Context) (PeerCredentials, bool) {
	if ctx == nil {
		return PeerCredentials{}, false
	}
	pr, ok := peer.FromContext(ctx)
	if !ok || pr == nil {
		return PeerCredentials{}, false
	}
	info, ok := pr.AuthInfo.(nodeAuthInfo)
	if !ok {
		return PeerCredentials{}, false
	}
	return info.peer, true
}

// AppendHandleMetadata attaches an explicit daemon session handle token to an
// outgoing gRPC context.
func AppendHandleMetadata(ctx context.Context, handle string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return metadata.AppendToOutgoingContext(ctx, NodeHandleMetadataKey, handle)
}

type nodeConnState struct {
	id              uint64
	peer            PeerCredentials
	closed          atomic.Bool
	closeOnce       sync.Once
	pinnedPrincipal authz.PrincipalID
	pinnedSession   [32]byte
	hasPinned       bool
	sessionProofs   map[[32]byte]struct{}
}

type nodeSessionState struct {
	proofHash          [32]byte
	claims             authz.SessionClaims
	connID             uint64
	requestsUsed       uint64
	activeRPCs         uint64
	logicalBytesUsed   uint64
	logicalBytesPinned uint64
	revoked            bool
	disconnected       bool
}

type nodeHandleEntry struct {
	token         string
	proofHash     [32]byte
	uid           uint32
	pid           int32
	hasPID        bool
	boundConnID   uint64
	expiresAtUnix int64
	revoked       bool
}

type nodeSocketConn struct {
	net.Conn
	server *NodeSocketServer
	conn   *nodeConnState
}

func (c *nodeSocketConn) Close() error {
	var err error
	c.conn.closeOnce.Do(func() {
		c.conn.closed.Store(true)
		c.server.disconnectConn(c.conn)
		err = c.Conn.Close()
	})
	return err
}

type nodeTransportCreds struct {
	server *NodeSocketServer
}

func (c *nodeTransportCreds) ClientHandshake(context.Context, string, net.Conn) (net.Conn, credentials.AuthInfo, error) {
	return nil, nil, ErrNodeSocketAuth
}

func (c *nodeTransportCreds) ServerHandshake(rawConn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	if c == nil || c.server == nil || rawConn == nil {
		return nil, nil, ErrNodeSocketAuth
	}
	return c.server.handshakePeer(rawConn)
}

func (c *nodeTransportCreds) Info() credentials.ProtocolInfo {
	return credentials.ProtocolInfo{
		SecurityProtocol: nodePeerAuthType,
		SecurityVersion:  "1.0",
	}
}

func (c *nodeTransportCreds) Clone() credentials.TransportCredentials {
	return &nodeTransportCreds{server: c.server}
}

func (c *nodeTransportCreds) OverrideServerName(string) error { return nil }

// NodeSocketServer serves objectsv1.ObjectService over an authenticated local
// Unix domain socket with OS peer-credential checks, per-job session binding,
// handle invalidation on disconnect/revocation/expiry, and per-session quotas.
type NodeSocketServer struct {
	cfg              NodeSocketConfig
	quota            SessionQuota
	allowedUIDs      map[uint32]struct{}
	pinSessionToConn bool
	pinConnToSession bool
	clock            func() (time.Time, error)

	socketPath string
	socketName string
	dirMode    os.FileMode
	sockMode   os.FileMode
	dirFile    *os.File
	dirRoot    *os.Root
	lis        net.Listener
	admitted   *transport.AdmittedServer
	objHandler *objectrpc.ObjectServiceHandler
	objStore   *CachedObjectStore

	mu                   sync.Mutex
	nextConnID           uint64
	conns                map[uint64]*nodeConnState
	sessions             map[[32]byte]*nodeSessionState
	handles              map[string]*nodeHandleEntry
	revokedProofs        map[[32]byte]int64
	revokedPrincipals    map[authz.PrincipalID]struct{}
	revokedAllFailClosed bool
	closed               bool
	serveDone            chan struct{}

	rejectedConns atomic.Uint64
	rejectedRPCs  atomic.Uint64
}

// CachedObjectStore adapts a private bounded Store (and optional read-through
// upstream on ErrNotFound only) to objectrpc.ObjectStore while failing closed
// on cache corruption, unavailability, or missing admitted session context.
type CachedObjectStore struct {
	store    *Store
	upstream objectrpc.ObjectStore
}

// NewCachedObjectStore constructs a fail-closed ObjectStore backed by store.
func NewCachedObjectStore(store *Store, upstream objectrpc.ObjectStore) (*CachedObjectStore, error) {
	if store == nil {
		return nil, ErrInvalidArgument
	}
	return &CachedObjectStore{store: store, upstream: upstream}, nil
}

// OpenObject returns a verified frame from the private cache if present, or
// queries optional upstream strictly on ErrNotFound (never bypassing corruption
// or unavailable storage). Requires an admitted session on ctx.
func (c *CachedObjectStore) OpenObject(ctx context.Context, kind objectsv1.ObjectKind, id model.TypedID, preferred []objectsv1.StorageCodec) (objectrpc.StoredObject, error) {
	if c == nil || c.store == nil || ctx == nil {
		return objectrpc.StoredObject{}, ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return objectrpc.StoredObject{}, err
	}
	admitted, ok := transport.AdmittedSessionFromContext(ctx)
	if !ok || admitted.Permit == nil {
		return objectrpc.StoredObject{}, ErrNodeSocketAuth
	}
	if err := id.Validate(); err != nil {
		return objectrpc.StoredObject{}, ErrInvalidArgument
	}
	switch kind {
	case objectsv1.ObjectKind_RAW_BLOB:
		if id.Kind() != model.BlobKind {
			return objectrpc.StoredObject{}, ErrInvalidArgument
		}
	case objectsv1.ObjectKind_RAW_CHANGESET:
		if id.Kind() != model.ChangesetKind {
			return objectrpc.StoredObject{}, ErrInvalidArgument
		}
	default:
		return objectrpc.StoredObject{}, ErrInvalidArgument
	}

	frame, _, err := c.store.GetFrame(ctx, id)
	if err == nil {
		if len(frame) < 22 {
			return objectrpc.StoredObject{}, objectrpc.ErrCorruptObject
		}
		rawTID, err := id.MarshalBinary()
		if err != nil {
			return objectrpc.StoredObject{}, objectrpc.ErrCorruptObject
		}
		dig := id.Digest()
		env := &objectsv1.ObjectEnvelope{
			EnvelopeVersion:   objectrpc.EnvelopeVersion,
			Codec:             objectsv1.StorageCodec_CODEC_RAW,
			ObjectKind:        kind,
			ObjectId:          &objectsv1.TypedObjectId{CanonicalTid: rawTID},
			LogicalFrameBytes: uint64(len(frame)),
			LogicalSha256:     dig[:],
			EncodedBytes:      uint64(len(frame)),
		}
		return objectrpc.StoredObject{
			Envelope: env,
			Reader:   io.NopCloser(bytes.NewReader(frame)),
		}, nil
	}
	if errors.Is(err, ErrNotFound) {
		if c.upstream != nil {
			return c.upstream.OpenObject(ctx, kind, id, preferred)
		}
		return objectrpc.StoredObject{}, objectrpc.ErrObjectNotFound
	}
	if errors.Is(err, ErrCorruptData) {
		return objectrpc.StoredObject{}, objectrpc.ErrCorruptObject
	}
	return objectrpc.StoredObject{}, err
}

// OpenNodeSocketServer binds and starts an authenticated Unix domain socket
// server for objectsv1.ObjectService backed by cfg.Store and cfg.Authority.
func OpenNodeSocketServer(cfg NodeSocketConfig) (_ *NodeSocketServer, err error) {
	if cfg.Store == nil || cfg.Authority == nil || cfg.Gate == nil {
		return nil, ErrInvalidArgument
	}
	if cfg.ObjectConfig.Tier != objectrpc.TierNode {
		return nil, ErrInvalidArgument
	}
	if cfg.SocketDir == "" || cfg.SocketName == "" ||
		strings.ContainsAny(cfg.SocketName, "/\\\x00") ||
		cfg.SocketName == "." || cfg.SocketName == ".." ||
		strings.ContainsRune(cfg.SocketDir, '\x00') {
		return nil, ErrInvalidArgument
	}
	dirMode := cfg.SocketDirMode
	if dirMode == 0 {
		dirMode = DefaultSocketDirMode
	}
	switch dirMode {
	case 0700, 0710, 0750:
	default:
		return nil, ErrInvalidArgument
	}
	sockMode := cfg.SocketMode
	if sockMode == 0 {
		sockMode = DefaultSocketMode
	}
	switch sockMode {
	case 0600, 0660:
	default:
		return nil, ErrInvalidArgument
	}
	if len(cfg.AllowedPeerUIDs) == 0 {
		return nil, ErrInvalidArgument
	}

	quota, ok := normalizeNodeQuota(cfg.Quota)
	if !ok {
		return nil, ErrInvalidArgument
	}
	clockFn := cfg.Clock
	if clockFn == nil {
		if cfg.ObjectConfig.Clock != nil {
			clockFn = cfg.ObjectConfig.Clock
		} else {
			clockFn = func() (time.Time, error) { return time.Now().UTC(), nil }
		}
	}

	cleanDir := filepath.Clean(cfg.SocketDir)
	absDir, err := filepath.Abs(cleanDir)
	if err != nil {
		return nil, ErrInvalidArgument
	}
	sockPath := filepath.Join(absDir, cfg.SocketName)
	if len(sockPath) > maxUnixSocketPathBytes {
		return nil, ErrInvalidArgument
	}

	cacheOwnerUID, hasCacheDisk, err := verifyIsolatedCacheAndSocketDirs(absDir, cfg.Store)
	if err != nil {
		return nil, err
	}

	daemonUID := uint32(os.Geteuid())
	allowedUIDs := make(map[uint32]struct{}, len(cfg.AllowedPeerUIDs))
	for _, uid := range cfg.AllowedPeerUIDs {
		// Peer jobs must never run as root (0), the daemon UID, or the cache owner UID;
		// otherwise a job could bypass the socket and read 0700/0400 cache files directly.
		if uid == 0 || uid == daemonUID || (hasCacheDisk && uid == cacheOwnerUID) {
			return nil, ErrInvalidArgument
		}
		allowedUIDs[uid] = struct{}{}
	}

	dirFile, err := os.OpenFile(absDir, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if err != nil {
		return nil, cacheDiskError(err)
	}
	defer func() {
		if err != nil {
			_ = dirFile.Close()
		}
	}()
	st, err := dirFile.Stat()
	if err != nil {
		return nil, cacheDiskError(err)
	}
	lst, err := os.Lstat(absDir)
	if err != nil {
		return nil, cacheDiskError(err)
	}
	if !cacheSecureMode(st, os.ModeDir|dirMode, true) ||
		!cacheSecureMode(lst, os.ModeDir|dirMode, true) ||
		!os.SameFile(st, lst) {
		return nil, ErrUnavailable
	}
	dirRoot, err := os.OpenRoot(absDir)
	if err != nil {
		return nil, cacheDiskError(err)
	}
	defer func() {
		if err != nil {
			_ = dirRoot.Close()
		}
	}()
	rootSelf, err := dirRoot.Lstat(".")
	if err != nil || !os.SameFile(st, rootSelf) {
		return nil, ErrUnavailable
	}

	// Only unlink a stale socket entry if it is an owned socket in dirRoot.
	if existing, lerr := dirRoot.Lstat(cfg.SocketName); lerr == nil {
		if existing.Mode()&os.ModeSocket == 0 || !ownedByEUID(existing) {
			return nil, ErrUnavailable
		}
		if rerr := dirRoot.Remove(cfg.SocketName); rerr != nil {
			return nil, cacheDiskError(rerr)
		}
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return nil, cacheDiskError(lerr)
	}

	pinSession := true
	if cfg.PinSessionToConn != nil {
		pinSession = *cfg.PinSessionToConn
	}
	pinConn := true
	if cfg.PinConnToSession != nil {
		pinConn = *cfg.PinConnToSession
	}

	objStore, err := NewCachedObjectStore(cfg.Store, cfg.Upstream)
	if err != nil {
		return nil, err
	}

	s := &NodeSocketServer{
		cfg:               cfg,
		quota:             quota,
		allowedUIDs:       allowedUIDs,
		pinSessionToConn:  pinSession,
		pinConnToSession:  pinConn,
		clock:             clockFn,
		socketPath:        sockPath,
		socketName:        cfg.SocketName,
		dirMode:           dirMode,
		sockMode:          sockMode,
		dirFile:           dirFile,
		dirRoot:           dirRoot,
		objStore:          objStore,
		nextConnID:        1,
		conns:             make(map[uint64]*nodeConnState),
		sessions:          make(map[[32]byte]*nodeSessionState),
		handles:           make(map[string]*nodeHandleEntry),
		revokedProofs:     make(map[[32]byte]int64),
		revokedPrincipals: make(map[authz.PrincipalID]struct{}),
		serveDone:         make(chan struct{}),
	}

	wrappedAuth := &nodeQuotaAuthority{server: s, inner: cfg.Authority}
	objCfg := cfg.ObjectConfig
	if objCfg.Clock == nil {
		objCfg.Clock = clockFn
	}
	objHandler, err := objectrpc.NewObjectService(objCfg, objectrpc.Ports{
		Authority: wrappedAuth,
		Objects:   objStore,
		Ranges:    cfg.Ranges,
	})
	if err != nil {
		return nil, err
	}
	s.objHandler = objHandler

	admitted, err := cfg.Gate.NewServer(
		transport.WithServerCredentials(&nodeTransportCreds{server: s}),
		transport.WithInnerUnaryInterceptor(s.unaryInterceptor()),
		transport.WithInnerStreamInterceptor(s.streamInterceptor()),
	)
	if err != nil {
		return nil, err
	}
	objectsv1.RegisterObjectServiceServer(admitted, objHandler)
	s.admitted = admitted

	lis, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, cacheDiskError(err)
	}
	defer func() {
		if err != nil {
			_ = lis.Close()
			_ = dirRoot.Remove(cfg.SocketName)
		}
	}()
	if err = os.Chmod(sockPath, sockMode); err != nil {
		return nil, cacheDiskError(err)
	}
	sockInfo, err := dirRoot.Lstat(cfg.SocketName)
	if err != nil {
		return nil, cacheDiskError(err)
	}
	if sockInfo.Mode()&os.ModeSocket == 0 || !cacheSecureMode(sockInfo, os.ModeSocket|sockMode, false) {
		return nil, ErrUnavailable
	}
	s.lis = lis

	go func() {
		defer close(s.serveDone)
		_ = s.admitted.Serve(s.lis)
	}()
	return s, nil
}

func normalizeNodeQuota(in SessionQuota) (SessionQuota, bool) {
	def := DefaultSessionQuota()
	if in.MaxTrackedSessions < 0 || in.MaxTrackedHandles < 0 {
		return SessionQuota{}, false
	}
	if in.MaxRequests == 0 {
		in.MaxRequests = def.MaxRequests
	}
	if in.MaxConcurrent == 0 {
		in.MaxConcurrent = def.MaxConcurrent
	}
	if in.MaxLogicalBytes == 0 {
		in.MaxLogicalBytes = def.MaxLogicalBytes
	}
	if in.MaxTrackedSessions == 0 {
		in.MaxTrackedSessions = def.MaxTrackedSessions
	}
	if in.MaxTrackedHandles == 0 {
		in.MaxTrackedHandles = def.MaxTrackedHandles
	}
	return in, true
}

func verifyIsolatedCacheAndSocketDirs(socketDir string, store *Store) (uint32, bool, error) {
	if store == nil {
		return 0, false, ErrInvalidArgument
	}
	store.diskMu.Lock()
	diskPath := store.diskPath
	storeClosed := store.diskMap == nil && store.opts.MaxDiskBytes > 0
	store.diskMu.Unlock()
	if storeClosed {
		return 0, false, ErrClosed
	}
	if diskPath == "" {
		return 0, false, nil
	}
	absDisk, err := filepath.Abs(filepath.Clean(diskPath))
	if err != nil {
		return 0, false, ErrInvalidArgument
	}
	realSock := socketDir
	if r, rerr := filepath.EvalSymlinks(socketDir); rerr == nil {
		realSock = r
	}
	realDisk := absDisk
	if r, rerr := filepath.EvalSymlinks(absDisk); rerr == nil {
		realDisk = r
	}
	sep := string(filepath.Separator)
	if realSock == realDisk ||
		strings.HasPrefix(realSock+sep, realDisk+sep) ||
		strings.HasPrefix(realDisk+sep, realSock+sep) {
		return 0, false, ErrInvalidArgument
	}
	sockStat, e1 := os.Lstat(socketDir)
	diskStat, e2 := os.Lstat(absDisk)
	if e1 != nil || e2 != nil {
		return 0, false, ErrUnavailable
	}
	if os.SameFile(sockStat, diskStat) || !cacheSecureMode(diskStat, os.ModeDir|0700, true) {
		return 0, false, ErrUnavailable
	}
	st, ok := diskStat.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false, ErrUnavailable
	}
	return st.Uid, true, nil
}

func ownedByEUID(info os.FileInfo) bool {
	if info == nil {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Geteuid())
}

// SocketPath returns the bound filesystem path of the Unix socket.
func (s *NodeSocketServer) SocketPath() string {
	if s == nil {
		return ""
	}
	return s.socketPath
}

// Stats returns a consistent snapshot of connection, session, and rejection counts.
func (s *NodeSocketServer) Stats() NodeSocketStats {
	if s == nil {
		return NodeSocketStats{}
	}
	s.mu.Lock()
	activeConns := len(s.conns)
	activeSess := 0
	for _, sess := range s.sessions {
		if !sess.revoked && !sess.disconnected {
			activeSess++
		}
	}
	activeHandles := 0
	for _, h := range s.handles {
		if !h.revoked {
			activeHandles++
		}
	}
	s.mu.Unlock()
	return NodeSocketStats{
		ActiveConnections:   activeConns,
		ActiveSessions:      activeSess,
		ActiveHandles:       activeHandles,
		RejectedConnections: s.rejectedConns.Load(),
		RejectedRPCs:        s.rejectedRPCs.Load(),
	}
}

// SessionStats returns quota and lifecycle stats for one verified session proof hash.
func (s *NodeSocketServer) SessionStats(proofHash [32]byte) (SessionStats, bool) {
	if s == nil {
		return SessionStats{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[proofHash]
	if !ok {
		return SessionStats{}, false
	}
	return SessionStats{
		RequestsUsed:       sess.requestsUsed,
		ActiveRPCs:         sess.activeRPCs,
		LogicalBytesUsed:   sess.logicalBytesUsed,
		LogicalBytesPinned: sess.logicalBytesPinned,
		Revoked:            sess.revoked,
		Disconnected:       sess.disconnected,
	}, true
}

// RegisterSessionHandle issues an opaque handle bound to (peer, verifiedSession)
// and pins it to the first connection presenting that handle under matching peer
// credentials.
func (s *NodeSocketServer) RegisterSessionHandle(ctx context.Context, peer PeerCredentials, vs authz.VerifiedSession) (string, error) {
	if s == nil || ctx == nil {
		return "", ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if s.cfg.Verifier != nil && !s.cfg.Verifier.Owns(vs) {
		return "", ErrNodeSocketAuth
	}
	claims := vs.Claims()
	if claims.Repository == ([16]byte{}) || claims.Session == ([32]byte{}) || vs.ProofHash() == ([32]byte{}) {
		return "", ErrInvalidArgument
	}
	now, err := s.clock()
	if err != nil || now.IsZero() {
		return "", ErrUnavailable
	}
	if !s.sessionTimeValid(now, claims) {
		return "", ErrNodeSocketAuth
	}
	var raw [24]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", ErrUnavailable
	}
	token := "cns-" + hex.EncodeToString(raw[:])

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return "", ErrClosed
	}
	if _, ok := s.allowedUIDs[peer.UID]; !ok {
		return "", ErrNodeSocketAuth
	}
	if s.revokedAllFailClosed {
		return "", ErrNodeSocketAuth
	}
	proofHash := vs.ProofHash()
	if _, rev := s.revokedProofs[proofHash]; rev {
		return "", ErrNodeSocketAuth
	}
	if _, rev := s.revokedPrincipals[claims.Principal]; rev {
		return "", ErrNodeSocketAuth
	}
	if sess, ok := s.sessions[proofHash]; ok && (sess.revoked || sess.disconnected) {
		return "", ErrNodeSocketAuth
	}
	if len(s.handles) >= s.quota.MaxTrackedHandles {
		nowUnix := now.Unix()
		for k, h := range s.handles {
			if h.revoked || nowUnix >= h.expiresAtUnix {
				delete(s.handles, k)
			}
			if len(s.handles) < s.quota.MaxTrackedHandles {
				break
			}
		}
		if len(s.handles) >= s.quota.MaxTrackedHandles {
			return "", ErrResourceExhausted
		}
	}
	s.handles[token] = &nodeHandleEntry{
		token:         token,
		proofHash:     proofHash,
		uid:           peer.UID,
		pid:           peer.PID,
		hasPID:        peer.HasPID,
		expiresAtUnix: claims.ExpiresAtUnix,
	}
	return token, nil
}

// RevokeHandle invalidates a registered handle token immediately.
func (s *NodeSocketServer) RevokeHandle(token string) {
	if s == nil || token == "" {
		return
	}
	s.mu.Lock()
	if h, ok := s.handles[token]; ok {
		h.revoked = true
	}
	s.mu.Unlock()
}

// RevokeSession invalidates one session (and all handles bound to its proof hash)
// immediately without affecting other users or sessions.
func (s *NodeSocketServer) RevokeSession(proofHash [32]byte) {
	if s == nil || proofHash == ([32]byte{}) {
		return
	}
	nowUnix := int64(0)
	if now, err := s.clock(); err == nil {
		nowUnix = now.Unix()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	exp := nowUnix + 3600
	if sess, ok := s.sessions[proofHash]; ok {
		sess.revoked = true
		if sess.claims.ExpiresAtUnix > exp {
			exp = sess.claims.ExpiresAtUnix
		}
	}
	if len(s.revokedProofs) >= s.quota.MaxTrackedSessions {
		for k, until := range s.revokedProofs {
			if nowUnix > 0 && nowUnix >= until {
				delete(s.revokedProofs, k)
			}
		}
	}
	if _, exists := s.revokedProofs[proofHash]; exists || len(s.revokedProofs) < s.quota.MaxTrackedSessions {
		s.revokedProofs[proofHash] = exp
	} else {
		// Fail closed without growing revocation state past MaxTrackedSessions.
		s.revokedAllFailClosed = true
	}
	for _, h := range s.handles {
		if h.proofHash == proofHash {
			h.revoked = true
		}
	}
}

// RevokePrincipal invalidates all current and bound sessions/handles for principal.
func (s *NodeSocketServer) RevokePrincipal(principal authz.PrincipalID) {
	if s == nil || principal == (authz.PrincipalID{}) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.revokedPrincipals[principal]; exists || len(s.revokedPrincipals) < s.quota.MaxTrackedSessions {
		s.revokedPrincipals[principal] = struct{}{}
	} else {
		s.revokedAllFailClosed = true
	}
	for proofHash, sess := range s.sessions {
		if sess.claims.Principal == principal {
			sess.revoked = true
			for _, h := range s.handles {
				if h.proofHash == proofHash {
					h.revoked = true
				}
			}
		}
	}
}

// Close shuts down the socket listener, invalidates active sessions, unlinks the
// verified socket endpoint, and releases owned directory descriptors.
func (s *NodeSocketServer) Close() error {
	if s == nil {
		return ErrInvalidArgument
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		<-s.serveDone
		return nil
	}
	s.closed = true
	for _, conn := range s.conns {
		conn.closed.Store(true)
	}
	for _, sess := range s.sessions {
		sess.disconnected = true
	}
	for _, h := range s.handles {
		h.revoked = true
	}
	s.mu.Unlock()

	var errs []error
	if s.lis != nil {
		errs = append(errs, s.lis.Close())
	}
	if s.admitted != nil {
		s.admitted.Stop()
	}
	<-s.serveDone

	if s.dirRoot != nil && s.socketName != "" {
		if info, err := s.dirRoot.Lstat(s.socketName); err == nil {
			if info.Mode()&os.ModeSocket != 0 && ownedByEUID(info) {
				if rerr := s.dirRoot.Remove(s.socketName); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
					errs = append(errs, cacheDiskError(rerr))
				}
			}
		}
	}
	if s.dirRoot != nil {
		errs = append(errs, s.dirRoot.Close())
	}
	if s.dirFile != nil {
		errs = append(errs, s.dirFile.Close())
	}
	return errors.Join(errs...)
}

func (s *NodeSocketServer) handshakePeer(rawConn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	reader := s.cfg.peerCredReader
	if reader == nil {
		reader = readUnixPeerCredentials
	}
	creds, err := reader(rawConn)
	if err != nil {
		s.rejectedConns.Add(1)
		return nil, nil, status.Error(codes.Unauthenticated, "peer credentials unavailable")
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		s.rejectedConns.Add(1)
		return nil, nil, status.Error(codes.Unavailable, "server closed")
	}
	if _, ok := s.allowedUIDs[creds.UID]; !ok {
		s.mu.Unlock()
		s.rejectedConns.Add(1)
		return nil, nil, status.Error(codes.PermissionDenied, "peer uid denied")
	}
	id := s.nextConnID
	s.nextConnID++
	conn := &nodeConnState{
		id:            id,
		peer:          creds,
		sessionProofs: make(map[[32]byte]struct{}),
	}
	s.conns[id] = conn
	s.mu.Unlock()

	return &nodeSocketConn{Conn: rawConn, server: s, conn: conn}, nodeAuthInfo{
		server: s,
		conn:   conn,
		peer:   creds,
	}, nil
}

func (s *NodeSocketServer) disconnectConn(conn *nodeConnState) {
	if s == nil || conn == nil {
		return
	}
	s.mu.Lock()
	delete(s.conns, conn.id)
	for proofHash := range conn.sessionProofs {
		if sess, ok := s.sessions[proofHash]; ok && sess.connID == conn.id {
			sess.disconnected = true
		}
	}
	for _, h := range s.handles {
		if h.boundConnID == conn.id {
			h.revoked = true
		}
	}
	s.mu.Unlock()
}

func (s *NodeSocketServer) unaryInterceptor() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		sess, err := s.enterRPC(ctx)
		if err != nil {
			s.rejectedRPCs.Add(1)
			return nil, err
		}
		defer s.leaveRPC(sess)
		return handler(context.WithValue(ctx, nodeSessionContextKey{}, sess), req)
	}
}

func (s *NodeSocketServer) streamInterceptor() grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		ctx := ss.Context()
		sess, err := s.enterRPC(ctx)
		if err != nil {
			s.rejectedRPCs.Add(1)
			return err
		}
		defer s.leaveRPC(sess)
		return handler(srv, &nodeWrappedStream{
			ServerStream: ss,
			ctx:          context.WithValue(ctx, nodeSessionContextKey{}, sess),
		})
	}
}

type nodeWrappedStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (w *nodeWrappedStream) Context() context.Context { return w.ctx }

func (s *NodeSocketServer) enterRPC(ctx context.Context) (*nodeSessionState, error) {
	if s == nil || ctx == nil {
		return nil, status.Error(codes.InvalidArgument, "invalid context")
	}
	if err := ctx.Err(); err != nil {
		return nil, status.FromContextError(err).Err()
	}
	pr, ok := peer.FromContext(ctx)
	if !ok || pr == nil {
		return nil, status.Error(codes.Unauthenticated, "missing peer credentials")
	}
	info, ok := pr.AuthInfo.(nodeAuthInfo)
	if !ok || info.server != s || info.conn == nil {
		return nil, status.Error(codes.Unauthenticated, "invalid peer credentials")
	}
	if info.conn.closed.Load() {
		return nil, status.Error(codes.Unauthenticated, "connection closed")
	}
	admitted, ok := transport.AdmittedSessionFromContext(ctx)
	if !ok || admitted.Permit == nil {
		return nil, status.Error(codes.Unauthenticated, "unauthenticated")
	}
	if s.cfg.Verifier != nil && !s.cfg.Verifier.Owns(admitted.Session) {
		return nil, status.Error(codes.Unauthenticated, "unauthenticated")
	}
	vs := admitted.Session
	claims := vs.Claims()
	proofHash := vs.ProofHash()
	if claims.Repository == ([16]byte{}) || claims.Session == ([32]byte{}) || proofHash == ([32]byte{}) {
		return nil, status.Error(codes.Unauthenticated, "unauthenticated")
	}

	now, err := s.clock()
	if err != nil || now.IsZero() {
		return nil, status.Error(codes.Unavailable, "clock unavailable")
	}
	if !s.sessionTimeValid(now, claims) {
		return nil, status.Error(codes.Unauthenticated, "session expired")
	}

	var handleToken string
	if md, hasMD := metadata.FromIncomingContext(ctx); hasMD {
		vals := md.Get(NodeHandleMetadataKey)
		if len(vals) > 1 {
			return nil, status.Error(codes.Unauthenticated, "duplicate node handle")
		}
		if len(vals) == 1 {
			handleToken = vals[0]
		}
	}
	if s.cfg.RequireSessionHandle && handleToken == "" {
		return nil, status.Error(codes.Unauthenticated, "missing node handle")
	}
	if len(handleToken) > maxNodeHandleTokenBytes {
		return nil, status.Error(codes.Unauthenticated, "invalid node handle")
	}

	s.mu.Lock()
	if s.closed || info.conn.closed.Load() {
		s.mu.Unlock()
		return nil, status.Error(codes.Unauthenticated, "connection closed")
	}
	if _, ok := s.allowedUIDs[info.peer.UID]; !ok {
		s.mu.Unlock()
		return nil, status.Error(codes.PermissionDenied, "peer uid denied")
	}
	if s.revokedAllFailClosed {
		s.mu.Unlock()
		return nil, status.Error(codes.PermissionDenied, "revocation table saturated")
	}
	if _, rev := s.revokedPrincipals[claims.Principal]; rev {
		s.mu.Unlock()
		return nil, status.Error(codes.PermissionDenied, "principal revoked")
	}
	if _, rev := s.revokedProofs[proofHash]; rev {
		s.mu.Unlock()
		return nil, status.Error(codes.PermissionDenied, "session revoked")
	}

	// Pin connection to one logical (Principal, Session) identity while allowing
	// same-session proof renewals over the pinned connection; cross-connection
	// replay and disconnected proofs are separately rejected via sess state below.
	if s.pinConnToSession && info.conn.hasPinned {
		if info.conn.pinnedPrincipal != claims.Principal || info.conn.pinnedSession != claims.Session {
			s.mu.Unlock()
			return nil, status.Error(codes.PermissionDenied, "connection pinned to different session")
		}
	}

	var handleEntry *nodeHandleEntry
	if handleToken != "" {
		h, exists := s.handles[handleToken]
		if !exists || h.revoked || now.Unix() >= h.expiresAtUnix ||
			h.proofHash != proofHash || h.uid != info.peer.UID ||
			(h.hasPID && info.peer.HasPID && h.pid != info.peer.PID) {
			s.mu.Unlock()
			return nil, status.Error(codes.Unauthenticated, "invalid node handle")
		}
		if h.boundConnID != 0 && h.boundConnID != info.conn.id {
			s.mu.Unlock()
			return nil, status.Error(codes.PermissionDenied, "node handle bound to different connection")
		}
		handleEntry = h
	}

	sess, exists := s.sessions[proofHash]
	if !exists {
		if len(s.sessions) >= s.quota.MaxTrackedSessions {
			for k, existing := range s.sessions {
				// Evict ONLY genuinely expired sessions so unexpired disconnected
				// tombstones and quota accounting cannot be erased by table pressure.
				if existing.activeRPCs == 0 && !s.sessionTimeValid(now, existing.claims) {
					delete(s.sessions, k)
				}
				if len(s.sessions) < s.quota.MaxTrackedSessions {
					break
				}
			}
			if len(s.sessions) >= s.quota.MaxTrackedSessions {
				s.mu.Unlock()
				return nil, status.Error(codes.ResourceExhausted, "node session table full")
			}
		}
		sess = &nodeSessionState{
			proofHash: proofHash,
			claims:    claims,
			connID:    info.conn.id,
		}
		s.sessions[proofHash] = sess
		info.conn.sessionProofs[proofHash] = struct{}{}
	} else {
		if sess.revoked || sess.disconnected {
			s.mu.Unlock()
			return nil, status.Error(codes.Unauthenticated, "session invalidated")
		}
		if s.pinSessionToConn && sess.connID != info.conn.id {
			s.mu.Unlock()
			return nil, status.Error(codes.PermissionDenied, "session bound to different connection")
		}
	}

	if sess.requestsUsed >= s.quota.MaxRequests || sess.activeRPCs >= s.quota.MaxConcurrent {
		s.mu.Unlock()
		return nil, status.Error(codes.ResourceExhausted, "session quota exceeded")
	}
	if s.pinConnToSession && !info.conn.hasPinned {
		info.conn.hasPinned = true
		info.conn.pinnedPrincipal = claims.Principal
		info.conn.pinnedSession = claims.Session
	}
	if handleEntry != nil && handleEntry.boundConnID == 0 {
		handleEntry.boundConnID = info.conn.id
	}
	sess.requestsUsed++
	sess.activeRPCs++
	s.mu.Unlock()

	okReturn := false
	defer func() {
		if !okReturn {
			s.leaveRPC(sess)
		}
	}()

	if s.cfg.PeerAuthorizer != nil {
		if err := s.cfg.PeerAuthorizer(ctx, info.peer, vs); err != nil {
			return nil, status.Error(codes.PermissionDenied, "peer authorization denied")
		}
	}
	if s.cfg.PolicyFreshness != nil {
		if err := s.cfg.PolicyFreshness(ctx, vs); err != nil {
			return nil, status.Error(codes.FailedPrecondition, "policy freshness check failed")
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, status.FromContextError(err).Err()
	}
	okReturn = true
	return sess, nil
}

func (s *NodeSocketServer) leaveRPC(sess *nodeSessionState) {
	if s == nil || sess == nil {
		return
	}
	s.mu.Lock()
	if sess.activeRPCs > 0 {
		sess.activeRPCs--
	}
	s.mu.Unlock()
}

func (s *NodeSocketServer) sessionTimeValid(now time.Time, c authz.SessionClaims) bool {
	u := now.Unix()
	if u < c.NotBeforeUnix {
		return false
	}
	exp := c.ExpiresAtUnix
	errSec := int64(0)
	if s.cfg.ObjectConfig.MaxClockError > 0 {
		errSec = int64((s.cfg.ObjectConfig.MaxClockError + time.Second - 1) / time.Second)
	}
	return u <= exp-errSec-1 || (errSec == 0 && u < exp)
}

func (s *NodeSocketServer) checkSessionLive(ctx context.Context, sess *nodeSessionState) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	now, err := s.clock()
	if err != nil || now.IsZero() {
		return objectrpc.AuthorityError{Code: objectrpc.AuthorityUnavailable}
	}
	s.mu.Lock()
	closed := s.closed || s.revokedAllFailClosed
	revoked := sess.revoked || sess.disconnected
	claims := sess.claims
	if _, r := s.revokedPrincipals[claims.Principal]; r {
		revoked = true
	}
	if _, r := s.revokedProofs[sess.proofHash]; r {
		revoked = true
	}
	s.mu.Unlock()
	if closed || revoked {
		return objectrpc.AuthorityError{Code: objectrpc.AuthorityFailedPrecondition}
	}
	if !s.sessionTimeValid(now, claims) {
		return objectrpc.AuthorityError{Code: objectrpc.AuthorityFailedPrecondition}
	}
	if s.cfg.PolicyFreshness != nil {
		admitted, ok := transport.AdmittedSessionFromContext(ctx)
		if !ok || s.cfg.PolicyFreshness(ctx, admitted.Session) != nil {
			return objectrpc.AuthorityError{Code: objectrpc.AuthorityFailedPrecondition}
		}
	}
	return nil
}

func (s *NodeSocketServer) reserveSessionLogicalBytes(ctx context.Context, sess *nodeSessionState, payloadBytes uint64) error {
	if err := s.checkSessionLive(ctx, sess); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || sess.revoked || sess.disconnected {
		return objectrpc.AuthorityError{Code: objectrpc.AuthorityFailedPrecondition}
	}
	if payloadBytes > s.quota.MaxLogicalBytes ||
		sess.logicalBytesUsed > s.quota.MaxLogicalBytes-payloadBytes ||
		sess.logicalBytesPinned > s.quota.MaxLogicalBytes-sess.logicalBytesUsed-payloadBytes {
		return objectrpc.AuthorityError{Code: objectrpc.AuthorityResourceExhausted}
	}
	sess.logicalBytesPinned += payloadBytes
	return nil
}

func (s *NodeSocketServer) releaseSessionLogicalBytes(sess *nodeSessionState, reserved, committed uint64) {
	if s == nil || sess == nil {
		return
	}
	s.mu.Lock()
	if sess.logicalBytesPinned >= reserved {
		sess.logicalBytesPinned -= reserved
	} else {
		sess.logicalBytesPinned = 0
	}
	sess.logicalBytesUsed += committed
	s.mu.Unlock()
}

func nodeSessionFromContext(ctx context.Context) (*nodeSessionState, bool) {
	if ctx == nil {
		return nil, false
	}
	sess, ok := ctx.Value(nodeSessionContextKey{}).(*nodeSessionState)
	return sess, ok && sess != nil
}

type nodeQuotaAuthority struct {
	server *NodeSocketServer
	inner  objectrpc.AuthorityPort
}

type nodeByteReservation struct {
	server    *NodeSocketServer
	sess      *nodeSessionState
	inner     objectrpc.ByteReservation
	reserved  uint64
	committed bool
	mu        sync.Mutex
}

func (a *nodeQuotaAuthority) AuthorizeReadBatch(ctx context.Context, req objectrpc.ReadBatchAuthRequest) (objectrpc.ReadBatchAuthResult, error) {
	sess, ok := nodeSessionFromContext(ctx)
	if !ok {
		return objectrpc.ReadBatchAuthResult{}, objectrpc.AuthorityError{Code: objectrpc.AuthorityDenied}
	}
	if err := a.server.checkSessionLive(ctx, sess); err != nil {
		return objectrpc.ReadBatchAuthResult{}, err
	}
	return a.inner.AuthorizeReadBatch(ctx, req)
}

func (a *nodeQuotaAuthority) ReserveLogicalBytes(ctx context.Context, lease objectrpc.StreamLease, payloadBytes uint64) (objectrpc.ByteReservation, error) {
	sess, ok := nodeSessionFromContext(ctx)
	if !ok {
		return nil, objectrpc.AuthorityError{Code: objectrpc.AuthorityDenied}
	}
	if err := a.server.reserveSessionLogicalBytes(ctx, sess, payloadBytes); err != nil {
		return nil, err
	}
	innerRes, err := a.inner.ReserveLogicalBytes(ctx, lease, payloadBytes)
	if err != nil {
		a.server.releaseSessionLogicalBytes(sess, payloadBytes, 0)
		return nil, err
	}
	return &nodeByteReservation{
		server:   a.server,
		sess:     sess,
		inner:    innerRes,
		reserved: payloadBytes,
	}, nil
}

func (r *nodeByteReservation) CommitOrRelease(exposedPayloadBytes uint64) error {
	r.mu.Lock()
	if r.committed {
		r.mu.Unlock()
		return nil
	}
	r.committed = true
	reserved := r.reserved
	r.mu.Unlock()

	if exposedPayloadBytes > reserved {
		exposedPayloadBytes = reserved
	}
	r.server.releaseSessionLogicalBytes(r.sess, reserved, exposedPayloadBytes)
	if r.inner != nil {
		return r.inner.CommitOrRelease(exposedPayloadBytes)
	}
	return nil
}

func (a *nodeQuotaAuthority) CheckFreshness(ctx context.Context, lease objectrpc.StreamLease, itemIndex uint32, grant *commonv1.ObjectGrant, nowUnixMillis int64) error {
	sess, ok := nodeSessionFromContext(ctx)
	if !ok {
		return objectrpc.AuthorityError{Code: objectrpc.AuthorityDenied}
	}
	if err := a.server.checkSessionLive(ctx, sess); err != nil {
		return err
	}
	return a.inner.CheckFreshness(ctx, lease, itemIndex, grant, nowUnixMillis)
}

func (a *nodeQuotaAuthority) VerifyCompletionToken(ctx context.Context, lease objectrpc.StreamLease, itemIndex uint32, kind objectsv1.ObjectKind, id model.TypedID, envelopeVersion uint32, grant *commonv1.ObjectGrant, token []byte, nowUnixMillis int64) (objectrpc.CompletionStatus, error) {
	sess, ok := nodeSessionFromContext(ctx)
	if !ok {
		return objectrpc.CompletionNotFound, objectrpc.AuthorityError{Code: objectrpc.AuthorityDenied}
	}
	if err := a.server.checkSessionLive(ctx, sess); err != nil {
		return objectrpc.CompletionNotFound, err
	}
	return a.inner.VerifyCompletionToken(ctx, lease, itemIndex, kind, id, envelopeVersion, grant, token, nowUnixMillis)
}

func (a *nodeQuotaAuthority) IssueCompletionToken(ctx context.Context, lease objectrpc.StreamLease, itemIndex uint32, kind objectsv1.ObjectKind, id model.TypedID, envelopeVersion uint32, grant *commonv1.ObjectGrant, nowUnixMillis int64) ([]byte, error) {
	sess, ok := nodeSessionFromContext(ctx)
	if !ok {
		return nil, objectrpc.AuthorityError{Code: objectrpc.AuthorityDenied}
	}
	if err := a.server.checkSessionLive(ctx, sess); err != nil {
		return nil, err
	}
	return a.inner.IssueCompletionToken(ctx, lease, itemIndex, kind, id, envelopeVersion, grant, nowUnixMillis)
}

func (a *nodeQuotaAuthority) AuthorizeRange(ctx context.Context, req objectrpc.RangeAuthRequest) (objectrpc.AuthorizedRange, error) {
	sess, ok := nodeSessionFromContext(ctx)
	if !ok {
		return objectrpc.AuthorizedRange{}, objectrpc.AuthorityError{Code: objectrpc.AuthorityDenied}
	}
	if err := a.server.checkSessionLive(ctx, sess); err != nil {
		return objectrpc.AuthorizedRange{}, err
	}
	return a.inner.AuthorizeRange(ctx, req)
}

// DialNodeSocket connects a gRPC ClientConn to an authenticated local Unix
// domain socket path. Callers must attach session credentials per RPC via
// transport.AppendSessionMetadata (and optional AppendHandleMetadata).
func DialNodeSocket(socketPath string, opts ...grpc.DialOption) (*grpc.ClientConn, error) {
	if socketPath == "" || strings.ContainsRune(socketPath, '\x00') || !filepath.IsAbs(socketPath) || len(socketPath) > maxUnixSocketPathBytes {
		return nil, ErrInvalidArgument
	}
	dialOpts := make([]grpc.DialOption, 0, len(opts)+1)
	dialOpts = append(dialOpts, grpc.WithTransportCredentials(insecure.NewCredentials()))
	dialOpts = append(dialOpts, opts...)
	return grpc.NewClient("unix://"+socketPath, dialOpts...)
}

func readUnixPeerCredentials(rawConn net.Conn) (PeerCredentials, error) {
	uc, ok := rawConn.(*net.UnixConn)
	if !ok || uc == nil {
		return PeerCredentials{}, ErrNodeSocketAuth
	}
	sc, err := uc.SyscallConn()
	if err != nil {
		return PeerCredentials{}, err
	}
	var creds PeerCredentials
	var sockErr error
	if err := sc.Control(func(fd uintptr) {
		switch runtime.GOOS {
		case "linux":
			var buf [linuxUcredSize]byte
			optLen := uint32(len(buf))
			_, _, errno := syscall.Syscall6(
				syscall.SYS_GETSOCKOPT,
				fd,
				uintptr(linuxSOLSocket),
				uintptr(linuxSOPeerCred),
				uintptr(unsafe.Pointer(&buf[0])),
				uintptr(unsafe.Pointer(&optLen)),
				0,
			)
			if errno != 0 || optLen != linuxUcredSize {
				sockErr = ErrNodeSocketAuth
				return
			}
			creds = PeerCredentials{
				PID:    int32(binary.NativeEndian.Uint32(buf[0:4])),
				UID:    binary.NativeEndian.Uint32(buf[4:8]),
				GID:    binary.NativeEndian.Uint32(buf[8:12]),
				HasPID: true,
			}
		case "darwin":
			var buf [darwinXucredSize]byte
			optLen := uint32(len(buf))
			_, _, errno := syscall.Syscall6(
				syscall.SYS_GETSOCKOPT,
				fd,
				uintptr(darwinSOLLocal),
				uintptr(darwinLocalPeerCred),
				uintptr(unsafe.Pointer(&buf[0])),
				uintptr(unsafe.Pointer(&optLen)),
				0,
			)
			if errno != 0 || optLen != darwinXucredSize {
				sockErr = ErrNodeSocketAuth
				return
			}
			version := binary.NativeEndian.Uint32(buf[0:4])
			if version != darwinXucredVersion {
				sockErr = ErrNodeSocketAuth
				return
			}
			creds.UID = binary.NativeEndian.Uint32(buf[4:8])
			var pidBuf [4]byte
			pidLen := uint32(len(pidBuf))
			if _, _, pidErrno := syscall.Syscall6(
				syscall.SYS_GETSOCKOPT,
				fd,
				uintptr(darwinSOLLocal),
				uintptr(darwinLocalPeerPID),
				uintptr(unsafe.Pointer(&pidBuf[0])),
				uintptr(unsafe.Pointer(&pidLen)),
				0,
			); pidErrno == 0 && pidLen == 4 {
				creds.PID = int32(binary.NativeEndian.Uint32(pidBuf[:]))
				creds.HasPID = true
			}
		default:
			sockErr = ErrNodeSocketAuth
		}
	}); err != nil {
		return PeerCredentials{}, err
	}
	if sockErr != nil {
		return PeerCredentials{}, sockErr
	}
	return creds, nil
}
