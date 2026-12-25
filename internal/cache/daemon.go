//go:build darwin || linux

package cache

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	objectsv1 "canopy.local/canopy/api/gen/objects/v1"
	"canopy.local/canopy/internal/authz"
	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/objectrpc"
	"canopy.local/canopy/internal/transport"
	"google.golang.org/protobuf/proto"
)

const (
	// DefaultDaemonFetchTimeout bounds one node-daemon read-through upstream fetch.
	DefaultDaemonFetchTimeout = 15 * time.Second
	// DefaultDaemonMaxConcurrentMisses caps concurrent coalesced node-daemon misses.
	DefaultDaemonMaxConcurrentMisses = 16
	// DefaultDaemonMaxWaitersPerMiss caps waiters coalesced on a single miss key.
	DefaultDaemonMaxWaitersPerMiss = 128
)

// NodeDaemonConfig configures one local node cache daemon combining a bounded
// persistent two-tier Store, strict TierNode->TierRegional topology routing,
// verified read-through caching, and an authenticated Unix domain socket server.
type NodeDaemonConfig struct {
	CacheDir             string
	StoreOptions         Options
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

	RegionalUpstreams   []UpstreamEndpoint
	Topology            *TopologyConfig
	FetchTimeout        time.Duration
	MaxConcurrentMisses int
	MaxWaitersPerMiss   int

	ObjectConfig objectrpc.Config
	Authority    objectrpc.AuthorityPort
	Ranges       objectrpc.RangeStore
	Gate         *transport.AdmissionGate
	Verifier     *authz.SessionVerifier

	// peerCredReader overrides kernel getsockopt credential reads in tests only.
	peerCredReader func(net.Conn) (PeerCredentials, error)
}

// NodeDaemonStats captures bounded cache, socket, topology, and read-through metrics.
type NodeDaemonStats struct {
	Cache                Stats
	Socket               NodeSocketStats
	Topology             TopologyStats
	ReadThroughMisses    uint64
	ReadThroughCoalesced uint64
	ReadThroughStored    uint64
	ReadThroughCorrupt   uint64
}

type daemonMiss struct {
	key        missKey
	done       chan struct{}
	cancel     context.CancelFunc
	waiters    int
	leaderDone bool
	abandoned  bool
	frame      []byte
	err        error
}

type daemonReadThroughStore struct {
	store               *Store
	upstream            objectrpc.ObjectStore
	maxObjectBytes      uint64
	fetchTimeout        time.Duration
	maxConcurrentMisses int
	maxWaitersPerMiss   int

	lifeMu  sync.Mutex
	closing bool
	closed  bool
	wg      sync.WaitGroup

	mu       sync.Mutex
	inflight map[missKey]*daemonMiss

	misses    uint64
	coalesced uint64
	stored    uint64
	corrupt   uint64
}

// NodeDaemon manages the full lifecycle of a shared per-node object cache daemon,
// enforcing exclusive directory locking, bounded disk persistence across restarts,
// fail-closed tiering, and authenticated per-job Unix socket access.
type NodeDaemon struct {
	cacheDirFile *os.File
	store        *Store
	router       *TopologyRouter
	readThrough  *daemonReadThroughStore
	socket       *NodeSocketServer

	closeMu sync.Mutex
	closed  bool
}

// OpenNodeDaemon validates directory isolation, acquires an exclusive flock on
// cfg.CacheDir, opens/recovers the bounded two-tier Store, configures optional
// TierNode->TierRegional read-through routing, and binds NodeSocketServer.
func OpenNodeDaemon(cfg NodeDaemonConfig) (_ *NodeDaemon, err error) {
	if cfg.CacheDir == "" || cfg.StoreOptions.MaxDiskBytes == 0 {
		return nil, ErrInvalidArgument
	}
	if cfg.ObjectConfig.Tier != objectrpc.TierNode {
		return nil, ErrInvalidArgument
	}

	absCache, err := filepath.Abs(filepath.Clean(cfg.CacheDir))
	if err != nil {
		return nil, ErrInvalidArgument
	}
	cacheDirFile, err := os.OpenFile(absCache, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if err != nil {
		return nil, cacheDiskError(err)
	}
	defer func() {
		if err != nil {
			_ = syscall.Flock(int(cacheDirFile.Fd()), syscall.LOCK_UN)
			_ = cacheDirFile.Close()
		}
	}()
	st, err := cacheDirFile.Stat()
	if err != nil {
		return nil, cacheDiskError(err)
	}
	lst, err := os.Lstat(absCache)
	if err != nil {
		return nil, cacheDiskError(err)
	}
	if !cacheSecureMode(st, os.ModeDir|0700, true) || !cacheSecureMode(lst, os.ModeDir|0700, true) || !os.SameFile(st, lst) {
		return nil, ErrUnavailable
	}
	if ferr := syscall.Flock(int(cacheDirFile.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); ferr != nil {
		if errors.Is(ferr, syscall.EWOULDBLOCK) || errors.Is(ferr, syscall.EAGAIN) {
			return nil, ErrBusy
		}
		return nil, cacheDiskError(ferr)
	}

	storeOpts := cfg.StoreOptions
	if storeOpts.RecoveryBatch == 0 {
		storeOpts.RecoveryBatch = DefaultRecoveryBatch
	}
	store, err := OpenStore(absCache, storeOpts)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = store.Close()
		}
	}()

	var router *TopologyRouter
	var readThrough *daemonReadThroughStore
	if cfg.Topology != nil || len(cfg.RegionalUpstreams) > 0 {
		var topCfg TopologyConfig
		if cfg.Topology != nil {
			topCfg = *cfg.Topology
			if topCfg.LocalTier == "" {
				topCfg.LocalTier = objectrpc.TierNode
			}
			if len(cfg.RegionalUpstreams) > 0 && len(topCfg.Upstreams) == 0 {
				topCfg.Upstreams = cfg.RegionalUpstreams
			}
		} else {
			topCfg = TopologyConfig{
				LocalTier:             objectrpc.TierNode,
				Upstreams:             cfg.RegionalUpstreams,
				MaxConcurrentRequests: DefaultDaemonMaxConcurrentMisses,
				TotalDeadline:         10 * time.Second,
				AttemptDeadline:       5 * time.Second,
				MaxRetries:            1,
				RetryBackoff:          5 * time.Millisecond,
				FailureThreshold:      3,
				ShedCooldown:          5 * time.Second,
			}
		}
		if topCfg.LocalTier != objectrpc.TierNode {
			return nil, errors.Join(ErrTopologyDenied, ErrInvalidArgument)
		}
		router, err = NewTopologyRouter(topCfg)
		if err != nil {
			return nil, err
		}
		defer func() {
			if err != nil {
				_ = router.Close()
			}
		}()

		fetchTimeout := cfg.FetchTimeout
		if fetchTimeout <= 0 {
			fetchTimeout = DefaultDaemonFetchTimeout
		}
		maxMiss := cfg.MaxConcurrentMisses
		if maxMiss <= 0 {
			maxMiss = DefaultDaemonMaxConcurrentMisses
		}
		maxWaiters := cfg.MaxWaitersPerMiss
		if maxWaiters <= 0 {
			maxWaiters = DefaultDaemonMaxWaitersPerMiss
		}
		readThrough = &daemonReadThroughStore{
			store:               store,
			upstream:            router,
			maxObjectBytes:      storeOpts.MaxObjectBytes,
			fetchTimeout:        fetchTimeout,
			maxConcurrentMisses: maxMiss,
			maxWaitersPerMiss:   maxWaiters,
			inflight:            make(map[missKey]*daemonMiss),
		}
	}

	sockCfg := NodeSocketConfig{
		SocketDir:            cfg.SocketDir,
		SocketName:           cfg.SocketName,
		SocketDirMode:        cfg.SocketDirMode,
		SocketMode:           cfg.SocketMode,
		AllowedPeerUIDs:      cfg.AllowedPeerUIDs,
		RequireSessionHandle: cfg.RequireSessionHandle,
		PinSessionToConn:     cfg.PinSessionToConn,
		PinConnToSession:     cfg.PinConnToSession,
		PeerAuthorizer:       cfg.PeerAuthorizer,
		PolicyFreshness:      cfg.PolicyFreshness,
		Quota:                cfg.Quota,
		Clock:                cfg.Clock,
		Store:                store,
		ObjectConfig:         cfg.ObjectConfig,
		Authority:            cfg.Authority,
		Ranges:               cfg.Ranges,
		Gate:                 cfg.Gate,
		Verifier:             cfg.Verifier,
	}
	if readThrough != nil {
		sockCfg.Upstream = readThrough
	}
	if cfg.peerCredReader != nil {
		sockCfg.peerCredReader = cfg.peerCredReader
	}

	socket, err := OpenNodeSocketServer(sockCfg)
	if err != nil {
		if readThrough != nil {
			readThrough.closeAndDrain()
		}
		return nil, err
	}

	return &NodeDaemon{
		cacheDirFile: cacheDirFile,
		store:        store,
		router:       router,
		readThrough:  readThrough,
		socket:       socket,
	}, nil
}

// SocketPath returns the bound local Unix domain socket path.
func (d *NodeDaemon) SocketPath() string {
	if d == nil || d.socket == nil {
		return ""
	}
	return d.socket.SocketPath()
}

// RegisterSessionHandle issues a handle bound to the job's OS peer credentials
// and verified session. Fails closed once daemon shutdown begins.
func (d *NodeDaemon) RegisterSessionHandle(ctx context.Context, peer PeerCredentials, vs authz.VerifiedSession) (string, error) {
	if d == nil {
		return "", ErrInvalidArgument
	}
	d.closeMu.Lock()
	closed := d.closed
	sock := d.socket
	d.closeMu.Unlock()
	if closed || sock == nil {
		return "", ErrClosed
	}
	return sock.RegisterSessionHandle(ctx, peer, vs)
}

// RevokeHandle immediately invalidates one daemon session handle token.
func (d *NodeDaemon) RevokeHandle(token string) {
	if d == nil || d.socket == nil {
		return
	}
	d.socket.RevokeHandle(token)
}

// RevokeSession immediately invalidates one verified session proof and all bound handles.
func (d *NodeDaemon) RevokeSession(proofHash [32]byte) {
	if d == nil || d.socket == nil {
		return
	}
	d.socket.RevokeSession(proofHash)
}

// RevokePrincipal immediately invalidates all sessions and handles for principal.
func (d *NodeDaemon) RevokePrincipal(principal authz.PrincipalID) {
	if d == nil || d.socket == nil {
		return
	}
	d.socket.RevokePrincipal(principal)
}

// Stats returns a combined snapshot of local cache, socket, topology, and read-through metrics.
func (d *NodeDaemon) Stats() NodeDaemonStats {
	if d == nil {
		return NodeDaemonStats{}
	}
	var st NodeDaemonStats
	if d.store != nil {
		st.Cache = d.store.Stats()
	}
	if d.socket != nil {
		st.Socket = d.socket.Stats()
	}
	if d.router != nil {
		st.Topology = d.router.Stats()
	}
	if d.readThrough != nil {
		d.readThrough.mu.Lock()
		st.ReadThroughMisses = d.readThrough.misses
		st.ReadThroughCoalesced = d.readThrough.coalesced
		st.ReadThroughStored = d.readThrough.stored
		st.ReadThroughCorrupt = d.readThrough.corrupt
		d.readThrough.mu.Unlock()
	}
	return st
}

// Close gracefully stops the authenticated socket, cancels and drains in-flight
// read-through upstream fetches, closes topology routing and Store handles, and
// releases the exclusive directory lock so a subsequent daemon restart can recover cleanly.
func (d *NodeDaemon) Close() error {
	if d == nil {
		return ErrInvalidArgument
	}
	d.closeMu.Lock()
	if d.closed {
		d.closeMu.Unlock()
		return nil
	}
	d.closed = true
	d.closeMu.Unlock()

	var errs []error
	if d.socket != nil {
		errs = append(errs, d.socket.Close())
	}
	if d.readThrough != nil {
		d.readThrough.closeAndDrain()
	}
	if d.router != nil {
		errs = append(errs, d.router.Close())
	}
	if d.store != nil {
		errs = append(errs, d.store.Close())
	}
	if d.cacheDirFile != nil {
		errs = append(errs, cacheDiskError(syscall.Flock(int(d.cacheDirFile.Fd()), syscall.LOCK_UN)))
		errs = append(errs, d.cacheDirFile.Close())
	}
	return errors.Join(errs...)
}

func (rt *daemonReadThroughStore) closeAndDrain() {
	if rt == nil {
		return
	}
	rt.lifeMu.Lock()
	if rt.closed {
		rt.lifeMu.Unlock()
		return
	}
	rt.closing = true
	rt.mu.Lock()
	for _, call := range rt.inflight {
		if call.cancel != nil {
			call.cancel()
		}
	}
	rt.mu.Unlock()
	rt.lifeMu.Unlock()

	rt.wg.Wait()

	rt.lifeMu.Lock()
	rt.closed = true
	rt.lifeMu.Unlock()
}

// OpenObject coalesces cold upstream misses per (kind, id), verifies the canonical
// envelope and full SHA-256 frame, persists it into Store before returning, and never
// writes corrupt or unverified bytes to memory or disk.
func (rt *daemonReadThroughStore) OpenObject(ctx context.Context, kind objectsv1.ObjectKind, id model.TypedID, preferred []objectsv1.StorageCodec) (objectrpc.StoredObject, error) {
	if rt == nil || rt.store == nil || rt.upstream == nil || ctx == nil {
		return objectrpc.StoredObject{}, ErrInvalidArgument
	}
	if err := validateRegionalRequest(kind, id); err != nil {
		return objectrpc.StoredObject{}, err
	}
	codecs := normalizePreferredCodecs(preferred)
	if len(codecs) == 0 {
		return objectrpc.StoredObject{}, ErrInvalidArgument
	}

	key := missKey{kind: kind, id: id}

	rt.lifeMu.Lock()
	if rt.closed || rt.closing {
		rt.lifeMu.Unlock()
		return objectrpc.StoredObject{}, ErrClosed
	}
	rt.mu.Lock()
	rt.misses++
	if call, ok := rt.inflight[key]; ok && !call.abandoned {
		if call.waiters >= rt.maxWaitersPerMiss {
			rt.mu.Unlock()
			rt.lifeMu.Unlock()
			return objectrpc.StoredObject{}, ErrResourceExhausted
		}
		call.waiters++
		rt.coalesced++
		rt.mu.Unlock()
		rt.lifeMu.Unlock()
		return rt.awaitDelivery(ctx, call, id, kind, codecs)
	}
	if len(rt.inflight) >= rt.maxConcurrentMisses {
		rt.mu.Unlock()
		rt.lifeMu.Unlock()
		return objectrpc.StoredObject{}, ErrResourceExhausted
	}
	fetchCtx, cancel := context.WithTimeout(context.Background(), rt.fetchTimeout)
	call := &daemonMiss{
		key:     key,
		done:    make(chan struct{}),
		cancel:  cancel,
		waiters: 1,
	}
	rt.inflight[key] = call
	rt.wg.Add(1)
	rt.mu.Unlock()
	rt.lifeMu.Unlock()

	go rt.runFetch(fetchCtx, call, codecs)
	return rt.awaitDelivery(ctx, call, id, kind, codecs)
}

func (rt *daemonReadThroughStore) awaitDelivery(
	ctx context.Context,
	call *daemonMiss,
	id model.TypedID,
	kind objectsv1.ObjectKind,
	codecs []objectsv1.StorageCodec,
) (objectrpc.StoredObject, error) {
	var frame []byte
	var err error
	select {
	case <-call.done:
		frame = call.frame
		err = call.err
	case <-ctx.Done():
		err = ctx.Err()
	}

	rt.mu.Lock()
	call.waiters--
	if call.waiters == 0 && !call.leaderDone && call.cancel != nil {
		call.abandoned = true
		if rt.inflight[call.key] == call {
			delete(rt.inflight, call.key)
		}
		call.cancel()
	}
	rt.mu.Unlock()

	if err != nil {
		return objectrpc.StoredObject{}, err
	}
	env, encoded, err := buildDaemonDelivery(id, kind, frame, codecs)
	if err != nil {
		return objectrpc.StoredObject{}, err
	}
	return objectrpc.StoredObject{
		Envelope: env,
		Reader:   io.NopCloser(bytes.NewReader(encoded)),
	}, nil
}

func (rt *daemonReadThroughStore) runFetch(fetchCtx context.Context, call *daemonMiss, requestedCodecs []objectsv1.StorageCodec) {
	defer func() {
		call.cancel()
		rt.mu.Lock()
		call.leaderDone = true
		if rt.inflight[call.key] == call {
			delete(rt.inflight, call.key)
		}
		rt.mu.Unlock()
		rt.wg.Done()
		close(call.done)
	}()

	// Re-check Store in case a sibling fetch populated the object before dispatch.
	if cached, _, err := rt.store.GetFrame(fetchCtx, call.key.id); err == nil {
		if uint64(len(cached)) <= rt.maxObjectBytes && verifyCanonicalFrame(fetchCtx, call.key.id, cached, rt.maxObjectBytes) == nil {
			call.frame = cached
			return
		}
	}

	stored, err := rt.upstream.OpenObject(fetchCtx, call.key.kind, call.key.id, mergeSupportedCodecs(requestedCodecs))
	if err != nil {
		call.err = mapUpstreamError(fetchCtx, err)
		return
	}
	if stored.Reader == nil {
		rt.mu.Lock()
		rt.corrupt++
		rt.mu.Unlock()
		call.err = errors.Join(ErrCorruptData, objectrpc.ErrCorruptObject)
		return
	}
	defer stored.Reader.Close()

	if err := validateDaemonEnvelope(stored.Envelope, call.key.kind, call.key.id, rt.maxObjectBytes); err != nil {
		rt.mu.Lock()
		rt.corrupt++
		rt.mu.Unlock()
		call.err = errors.Join(ErrCorruptData, objectrpc.ErrCorruptObject)
		return
	}

	encoded, err := readExactBounded(fetchCtx, stored.Reader, stored.Envelope.EncodedBytes)
	if err != nil {
		if fetchCtx.Err() != nil {
			call.err = fetchCtx.Err()
			return
		}
		if errors.Is(err, ErrCorruptData) {
			rt.mu.Lock()
			rt.corrupt++
			rt.mu.Unlock()
			call.err = errors.Join(ErrCorruptData, objectrpc.ErrCorruptObject)
			return
		}
		call.err = err
		return
	}

	var rawFrame []byte
	switch stored.Envelope.Codec {
	case objectsv1.StorageCodec_CODEC_RAW:
		rawFrame = encoded
	case objectsv1.StorageCodec_CODEC_GZIP:
		rawFrame, err = decodeSingleMemberGZIP(fetchCtx, encoded, stored.Envelope.LogicalFrameBytes)
		if err != nil {
			if fetchCtx.Err() != nil {
				call.err = fetchCtx.Err()
				return
			}
			rt.mu.Lock()
			rt.corrupt++
			rt.mu.Unlock()
			call.err = errors.Join(ErrCorruptData, objectrpc.ErrCorruptObject)
			return
		}
	default:
		rt.mu.Lock()
		rt.corrupt++
		rt.mu.Unlock()
		call.err = errors.Join(ErrCorruptData, objectrpc.ErrCorruptObject)
		return
	}

	if err := verifyCanonicalFrame(fetchCtx, call.key.id, rawFrame, rt.maxObjectBytes); err != nil {
		if fetchCtx.Err() != nil {
			call.err = fetchCtx.Err()
			return
		}
		rt.mu.Lock()
		rt.corrupt++
		rt.mu.Unlock()
		call.err = errors.Join(ErrCorruptData, objectrpc.ErrCorruptObject)
		return
	}

	putRes, putErr := rt.store.PutFrame(fetchCtx, call.key.id, rawFrame)
	if putErr != nil {
		if errors.Is(putErr, ErrClosed) || errors.Is(putErr, ErrUnavailable) {
			call.err = errors.Join(ErrUnavailable, putErr)
			return
		}
		if fetchCtx.Err() != nil {
			call.err = fetchCtx.Err()
			return
		}
		if !putRes.StoredMemory && !putRes.StoredDisk {
			call.err = putErr
			return
		}
	}
	rt.mu.Lock()
	rt.stored++
	rt.mu.Unlock()
	call.frame = rawFrame
}

func validateDaemonEnvelope(env *objectsv1.ObjectEnvelope, kind objectsv1.ObjectKind, id model.TypedID, maxObjectBytes uint64) error {
	if env == nil ||
		env.EnvelopeVersion != objectrpc.EnvelopeVersion ||
		env.ObjectKind != kind ||
		env.ObjectId == nil ||
		len(env.ObjectId.CanonicalTid) != model.TypedIDSize ||
		len(env.LogicalSha256) != 32 {
		return ErrCorruptData
	}
	rawID, err := id.MarshalBinary()
	if err != nil || !bytes.Equal(env.ObjectId.CanonicalTid, rawID) {
		return ErrCorruptData
	}
	digest := id.Digest()
	if !bytes.Equal(env.LogicalSha256, digest[:]) {
		return ErrCorruptData
	}
	if proto.Size(env) > objectrpc.MaxObjectEnvelopeBytes {
		return ErrCorruptData
	}
	if env.LogicalFrameBytes < 22 ||
		env.LogicalFrameBytes > maxObjectBytes ||
		env.LogicalFrameBytes > objectrpc.MaxWholeFrameBytes {
		return ErrCorruptData
	}
	if err := model.ValidatePayloadLength(id.Kind(), env.LogicalFrameBytes-22); err != nil {
		return ErrCorruptData
	}
	if env.EncodedBytes == 0 || env.EncodedBytes > objectrpc.MaxWholeEncodedBytes {
		return ErrCorruptData
	}
	switch env.Codec {
	case objectsv1.StorageCodec_CODEC_RAW:
		if env.EncodedBytes != env.LogicalFrameBytes {
			return ErrCorruptData
		}
	case objectsv1.StorageCodec_CODEC_GZIP:
		minEncoded := env.LogicalFrameBytes / objectrpc.MaxExpansionRatio
		if env.LogicalFrameBytes%objectrpc.MaxExpansionRatio != 0 {
			minEncoded++
		}
		if env.EncodedBytes < minEncoded {
			return ErrCorruptData
		}
	default:
		return ErrCorruptData
	}
	return nil
}

func buildDaemonDelivery(id model.TypedID, kind objectsv1.ObjectKind, rawFrame []byte, codecs []objectsv1.StorageCodec) (*objectsv1.ObjectEnvelope, []byte, error) {
	var chosen objectsv1.StorageCodec
	var encoded []byte
	for _, c := range codecs {
		switch c {
		case objectsv1.StorageCodec_CODEC_RAW:
			if uint64(len(rawFrame)) <= objectrpc.MaxWholeEncodedBytes {
				chosen = objectsv1.StorageCodec_CODEC_RAW
				encoded = bytes.Clone(rawFrame)
			}
		case objectsv1.StorageCodec_CODEC_GZIP:
			if gz, ok := encodeGZIPBounded(rawFrame); ok {
				chosen = objectsv1.StorageCodec_CODEC_GZIP
				encoded = gz
			}
		}
		if encoded != nil {
			break
		}
	}
	if encoded == nil {
		return nil, nil, ErrResourceExhausted
	}
	rawID, err := id.MarshalBinary()
	if err != nil {
		return nil, nil, ErrInvalidArgument
	}
	digest := id.Digest()
	env := &objectsv1.ObjectEnvelope{
		EnvelopeVersion:   objectrpc.EnvelopeVersion,
		ObjectId:          &objectsv1.TypedObjectId{CanonicalTid: rawID},
		ObjectKind:        kind,
		Codec:             chosen,
		LogicalFrameBytes: uint64(len(rawFrame)),
		EncodedBytes:      uint64(len(encoded)),
		LogicalSha256:     append([]byte(nil), digest[:]...),
	}
	if proto.Size(env) > objectrpc.MaxObjectEnvelopeBytes {
		return nil, nil, errors.Join(ErrCorruptData, objectrpc.ErrCorruptObject)
	}
	return env, encoded, nil
}
